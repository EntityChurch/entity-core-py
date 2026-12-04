"""S-7 case (b) — a granter can revoke what it granted. K-23.

> *"A delegator B that granted C a link under A's root holds no revoke
> capability at A, and A is the only verifier of that chain: **B cannot revoke
> what it granted**."*

Nothing fails at B when this is broken. The authority simply stays live at A,
forever, and the only party who could notice is the one who cannot act. That
is why go's rows measure it from the wire and why these rows exercise the
**predicate** rather than a handler outcome: the predicate is where the three
checks live, and it is the part a local test can pin.

go measured red at this seat: `revocation_by_granter_without_revoke_cap`,
`_of_expired_link`, `_of_widened_link`, and both `withdrawal_*` rows.

.. rubric:: The three things that are NOT checked are the point

*"By signature and root is exactly three checks (rev 5): every link's
signature verifies against its `granter`; each link's `granter` is its
parent's `grantee`; and the root is rooted at this peer. Attenuation, caveats
and representability are **not** checked: a revocation only shrinks authority,
and refusing to revoke a malformed link is the one outcome that keeps it
alive."*

So `test_a_widened_link_is_still_revocable` and
`test_an_expired_link_is_still_revocable` are not leniency — they are the
item. A case-(b) predicate that checks attenuation fails both.
"""

from __future__ import annotations

import pytest

from entity_core.capability.revoke_authority import (
    case_b_authority,
    has_case_b_form,
    resolve_and_rehash_chain,
)
from entity_core.capability.token import CapabilityToken, Grant, MultiGranter
from entity_core.crypto.identity import Keypair
from entity_core.protocol.auth import (
    create_identity_entity,
    create_signature_entity,
)
from entity_core.protocol.entity import Entity


def _peer(seed: bytes):
    kp = Keypair.from_seed(seed.ljust(32, b"\x00"))
    ident = create_identity_entity(kp)
    return kp, ident, ident.compute_hash()


class _World:
    """A→B→C chain with every entity and signature resolvable."""

    def __init__(self, *, widened: bool = False, expiries=None):
        self.a = _peer(b"alice")
        self.b = _peer(b"bob")
        self.c = _peer(b"carol")
        self.entities: dict[bytes, dict] = {}
        self.signatures: dict[tuple[bytes, bytes], dict] = {}
        for _kp, ident, h in (self.a, self.b, self.c):
            self.entities[h] = ident.to_dict(include_hash=True)

        root_expiry = (expiries or [None, None])[0]
        leaf_expiry = (expiries or [None, None])[1]

        self.root = self._link(
            self.a, self.b[2], None, ["data/*"], expires_at=root_expiry,
        )
        # A "widened" leaf grants MORE than its parent — which ordinary chain
        # validation refuses and which case (b) must still allow to be
        # revoked.
        leaf_resources = ["*"] if widened else ["data/sub/*"]
        self.leaf = self._link(
            self.b, self.c[2], self.root["content_hash"], leaf_resources,
            expires_at=leaf_expiry,
        )

    def _link(self, granter, grantee_hash, parent, resources, *, expires_at=None):
        kp, _ident, granter_hash = granter
        token = CapabilityToken(
            grants=[Grant.create(
                handlers=["*"], resources=resources, operations=["*"],
            )],
            granter=granter_hash,
            grantee=grantee_hash,
            created_at=1_700_000_000_000,
            expires_at=expires_at,
            parent=parent,
        )
        entity = Entity.from_dict(token.to_entity())
        h = entity.compute_hash()
        wire = entity.to_dict(include_hash=True)
        self.entities[h] = wire
        sig = create_signature_entity(kp, h, granter_hash)
        self.signatures[(h, granter_hash)] = sig.to_dict(include_hash=True)
        return wire

    def lookup(self, h: bytes):
        return self.entities.get(bytes(h))

    def find_signature_by_signer(self, target: bytes, signer: bytes):
        return self.signatures.get((bytes(target), bytes(signer)))

    @property
    def local(self) -> str:
        return self.a[0].peer_id


# ---------------------------------------------------------------------------
# The form
# ---------------------------------------------------------------------------


def _execute(uri: str, operation: str, capability: bytes, token: bytes) -> dict:
    return {
        "type": "system/protocol/execute",
        "data": {
            "uri": uri,
            "operation": operation,
            "capability": capability,
            "params": {"data": {"token": token}},
        },
    }


def test_the_form_is_capability_equals_token():
    h = b"\x00" + b"\x01" * 32
    assert has_case_b_form(_execute("system/capability", "revoke", h, h)) is True


@pytest.mark.parametrize(
    ("label", "execute"),
    [
        (
            "a different capability",
            _execute(
                "system/capability", "revoke",
                b"\x00" + b"\x01" * 32, b"\x00" + b"\x02" * 32,
            ),
        ),
        (
            "another operation",
            _execute(
                "system/capability", "delegate",
                b"\x00" + b"\x01" * 32, b"\x00" + b"\x01" * 32,
            ),
        ),
        (
            "another handler",
            _execute(
                "system/tree", "revoke",
                b"\x00" + b"\x01" * 32, b"\x00" + b"\x01" * 32,
            ),
        ),
    ],
)
def test_other_shapes_are_not_the_case_b_form(label, execute):
    """The form test must be narrow, because a false positive here swaps the
    predicate on an ordinary request — and the case-(b) predicate does not
    check expiry, revocation or attenuation."""
    assert has_case_b_form(execute) is False, label


# ---------------------------------------------------------------------------
# The three checks
# ---------------------------------------------------------------------------


def test_a_delegator_may_revoke_the_link_it_granted_holding_no_capability():
    """`security.revocation_by_granter_without_revoke_cap` — `403` here.

    B granted C a link under A's root. B holds no revoke capability at A, and
    A is the only verifier of that chain. Under landed §6.2 B could not
    revoke it at all.
    """
    w = _World()
    verdict = case_b_authority(
        w.leaf, w.b[2], w.local, w.lookup, w.find_signature_by_signer,
    )
    assert verdict.authorized, verdict.reason
    assert verdict.kind == "marker"
    assert verdict.root_grantee == w.b[2], (
        "the write is charged to the ROOT GRANTEE — B, whom this peer chose "
        "— not to the revoker (rev 5, Q-13)"
    )


def test_a_granter_above_the_target_may_revoke_it():
    """*"The target's own granter **or any granter upstream of it**."*

    A granted the root, so A is upstream of the leaf and may revoke it. Here
    A is also the root peer, so this is the case that landed §6.2's *"holds
    revoke authority naturally"* sentence was actually true of.
    """
    w = _World()
    verdict = case_b_authority(
        w.leaf, w.a[2], w.local, w.lookup, w.find_signature_by_signer,
    )
    assert verdict.authorized, verdict.reason


def test_a_stranger_is_not_a_granter():
    """The negative control. C holds the leaf and granted nothing."""
    w = _World()
    verdict = case_b_authority(
        w.leaf, w.c[2], w.local, w.lookup, w.find_signature_by_signer,
    )
    assert not verdict.authorized
    assert "not a granter" in (verdict.reason or "")


def test_a_chain_rooted_elsewhere_is_refused():
    """Check 3. *"The root peer is the only verifier of a chain rooted at
    it, so the root peer is the only place any revocation of that chain needs
    to reach."* A chain rooted elsewhere is not ours to revoke."""
    w = _World()
    verdict = case_b_authority(
        w.leaf, w.b[2], w.c[0].peer_id, w.lookup, w.find_signature_by_signer,
    )
    assert not verdict.authorized
    assert "rooted at this peer" in (verdict.reason or "")


def test_a_link_whose_signature_does_not_verify_is_refused():
    """Check 1, and it is what stops a forged chain naming the author."""
    w = _World()
    forged = dict(w.signatures[(w.leaf["content_hash"], w.b[2])])
    forged["data"] = dict(forged["data"])
    forged["data"]["signature"] = b"\x00" * 64
    w.signatures[(w.leaf["content_hash"], w.b[2])] = forged
    verdict = case_b_authority(
        w.leaf, w.b[2], w.local, w.lookup, w.find_signature_by_signer,
    )
    assert not verdict.authorized
    assert "does not verify" in (verdict.reason or "")


def test_a_broken_linkage_is_refused():
    """Check 2: each link's `granter` is its parent's `grantee`.

    Without it, anyone could present a chain whose root this peer signed and
    a leaf naming themselves as granter, with no relationship between them.
    """
    w = _World()
    # Re-grant the root to someone other than B, keeping B as the leaf's
    # granter — so the leaf's granter is no longer the root's grantee.
    w.root = w._link(w.a, w.c[2], None, ["data/*"])
    w.leaf = w._link(w.b, w.c[2], w.root["content_hash"], ["data/sub/*"])
    verdict = case_b_authority(
        w.leaf, w.b[2], w.local, w.lookup, w.find_signature_by_signer,
    )
    assert not verdict.authorized
    assert "linkage broken" in (verdict.reason or "")


# ---------------------------------------------------------------------------
# What is deliberately NOT checked
# ---------------------------------------------------------------------------


def test_a_widened_link_is_still_revocable():
    """`security.revocation_by_granter_of_widened_link` (Q-32).

    The leaf grants `*` under a parent granting `data/*` — which ordinary
    chain validation refuses. *"Refusing to revoke a malformed link is the one
    outcome that keeps it alive."*
    """
    w = _World(widened=True)
    verdict = case_b_authority(
        w.leaf, w.b[2], w.local, w.lookup, w.find_signature_by_signer,
    )
    assert verdict.authorized, verdict.reason


def test_an_expired_link_is_still_revocable():
    """`security.revocation_by_granter_of_expired_link`.

    *"Its expiry and revocation are not checked, since revoking a dead link
    is harmless and the marker is never overwritten."*
    """
    w = _World(expiries=[1_000, 1_000])
    verdict = case_b_authority(
        w.leaf, w.b[2], w.local, w.lookup, w.find_signature_by_signer,
    )
    assert verdict.authorized, verdict.reason


# ---------------------------------------------------------------------------
# Resolution integrity (Q-17)
# ---------------------------------------------------------------------------


def test_a_wire_supplied_hash_that_lies_is_refused():
    """*"Taken from `included` or the store by its parent hash and
    **rehashed**, never keyed by a hash the wire supplied."*

    The attack is cheap and it defeats check 2 for free: a forged ancestor
    that merely CLAIMS a hash can name the author as its `grantee`.
    """
    w = _World()
    liar = dict(w.leaf)
    liar["content_hash"] = b"\x00" + b"\xee" * 32
    assert resolve_and_rehash_chain(liar, w.lookup) is None
    verdict = case_b_authority(
        liar, w.b[2], w.local, w.lookup, w.find_signature_by_signer,
    )
    assert not verdict.authorized


def test_an_unresolvable_parent_is_refused():
    w = _World()
    orphan = dict(w.leaf)
    del w.entities[w.root["content_hash"]]
    assert resolve_and_rehash_chain(orphan, w.lookup) is None


# ---------------------------------------------------------------------------
# A multi-granter constituent withdraws, and only from the root
# ---------------------------------------------------------------------------


class _FakeTree:
    """The smallest thing `peer_holds_group` needs: a path → **hash** map.

    ⚠ A path binds a *hash*, not an entity — `EntityTree.get` returns bytes
    and the entity comes from the content store. A stub that returned the
    entity would make `peer_holds_group` read as *"nothing bound"* and every
    withdrawal row would go green for the wrong reason.
    """

    def __init__(self, entries: dict | None = None):
        self.entries = dict(entries or {})

    def get(self, path: str):
        return self.entries.get(path)


class _GroupWorld:
    """A K-of-2 root at `audience` = alice, plus a link delegated below it."""

    def __init__(self):
        self.a = _peer(b"alice")
        self.b = _peer(b"bob")
        self.c = _peer(b"carol")
        self.d = _peer(b"dave")
        self.entities: dict[bytes, dict] = {}
        self.signatures: dict[tuple[bytes, bytes], dict] = {}
        for _kp, ident, h in (self.a, self.b, self.c, self.d):
            self.entities[h] = ident.to_dict(include_hash=True)

        root_token = CapabilityToken(
            grants=[Grant.create(
                handlers=["*"], resources=["*"], operations=["*"],
            )],
            granter=MultiGranter(
                signers=[self.a[2], self.b[2]],
                threshold=2,
                # A `system/hash`, not a peer-id (rev 6 #13 / `SA-PY-74`).
                audience=self.a[2],
            ),
            grantee=self.c[2],
            created_at=1_700_000_000_000,
        )
        root = Entity.from_dict(root_token.to_entity())
        self.root_hash = root.compute_hash()
        self.root = root.to_dict(include_hash=True)
        self.entities[self.root_hash] = self.root
        for kp, _ident, h in (self.a, self.b):
            sig = create_signature_entity(kp, self.root_hash, h)
            self.signatures[(self.root_hash, h)] = sig.to_dict(include_hash=True)

        below_token = CapabilityToken(
            grants=[Grant.create(
                handlers=["*"], resources=["*"], operations=["*"],
            )],
            granter=self.c[2],
            grantee=self.d[2],
            created_at=1_700_000_000_001,
            parent=self.root_hash,
        )
        below = Entity.from_dict(below_token.to_entity())
        self.below_hash = below.compute_hash()
        self.below = below.to_dict(include_hash=True)
        self.entities[self.below_hash] = self.below
        sig = create_signature_entity(self.c[0], self.below_hash, self.c[2])
        self.signatures[(self.below_hash, self.c[2])] = sig.to_dict(include_hash=True)

    def lookup(self, h: bytes):
        return self.entities.get(bytes(h))

    def find_signature_by_signer(self, target: bytes, signer: bytes):
        return self.signatures.get((bytes(target), bytes(signer)))

    @property
    def local(self) -> str:
        return self.a[0].peer_id

    @property
    def group_tree(self) -> _FakeTree:
        """A tree in which this peer **holds** the root's group (rev 6)."""
        from entity_core.capability.multi_granter import (
            group_entity_for,
            group_path,
        )

        granter = (self.root.get("data") or {}).get("granter")
        group = group_entity_for(granter)
        group_hash = group.compute_hash()
        return _FakeTree({group_path(group_hash): group_hash})

    def withdraw(self, target, author_hash, *, tree=None, local_hash=None):
        """`case_b_authority` with the rev-6/7 arguments wired."""
        return case_b_authority(
            target,
            author_hash,
            self.local,
            self.lookup,
            self.find_signature_by_signer,
            local_identity_hash=self.a[2] if local_hash is None else local_hash,
            entity_tree=tree,
        )


def test_a_constituent_targeting_the_root_writes_a_withdrawal():
    """*"A constituent's case-(b) revoke whose target is the root writes a
    **withdrawal, never a marker**."*

    Not a naming nicety. A withdrawal removes **one signature from a count**,
    so a root signed by `threshold + 1` survives it — which is the whole
    point of K-of-N. A marker at a withdrawal path kills a grant that is
    still valid, which is what go did at revision 4.
    """
    w = _GroupWorld()
    verdict = w.withdraw(w.root, w.b[2], tree=w.group_tree)
    assert verdict.authorized, verdict.reason
    assert verdict.kind == "withdrawal"


def test_a_withdrawal_names_no_payer_at_all():
    """Rev 9: the verdict carries **no** `charged_to`, because nothing pays.

    ⛔ **This row asserted the opposite two revisions running**, and the
    history is the point. Revision 6 charged a withdrawal to the constituent
    only *before* `threshold`, and revision 7 found that let the **withdrawer
    choose the payer**: the count is over the signatures in its own
    `included`, so it could include them and drain the root grantee's quota
    until that grantee's own case-(b) revokes answered `429`. Revision 7's
    answer was *"always the constituent."*

    Revision 9 removes the question. There is no quota to drain, so there is
    nobody to charge, and the field that recorded it is gone from the verdict
    and from both record types. `root_grantee` survives — a caller
    occasionally needs to name the party a chain is rooted at — but it is no
    longer a payer.
    """
    w = _GroupWorld()
    verdict = w.withdraw(w.root, w.b[2], tree=w.group_tree)
    assert verdict.authorized, verdict.reason
    assert not hasattr(verdict, "charged_to"), (
        "`charged_to` is withdrawn with the quota (rev 9, §15.1); leaving the "
        "field on the verdict leaves a payer a later caller can resurrect"
    )
    assert verdict.root_grantee == w.c[2]


def test_a_withdrawal_with_no_group_held_and_no_local_signature_is_refused():
    """Rev 6 #2 / rev 7 R-4: the condition on **every** withdrawal.

    Without it, any identity mints a root naming itself a signer and this
    peer the `audience`, signs it, and withdraws — **one durable write per
    fresh identity**, which is the bound revision 5 believed its root-grantee
    quota provided. Before `threshold` the attacker writes the root, so the
    attacker picks the grantee.

    Here the group is not bound and this peer's own signature over the root
    is not resolvable (no tree, no content store), so the withdrawal is
    refused.
    """
    w = _GroupWorld()
    verdict = w.withdraw(w.root, w.b[2], tree=_FakeTree())
    assert not verdict.authorized
    assert "group" in (verdict.reason or "")


def test_a_different_group_bound_at_the_groups_path_is_no_group():
    """Rev 7, the minor ruling: *"the lookup re-checks what it found."*

    The path is hex of a content hash, and a caller holding a capability on
    the path can bind something else there. An entity whose hash is not its
    path's is **no group**.
    """
    from entity_core.capability.multi_granter import (
        group_entity_for,
        group_path,
    )
    from entity_core.capability.token import MultiGranter

    w = _GroupWorld()
    granter = (w.root.get("data") or {}).get("granter")
    real = group_entity_for(granter)
    other = group_entity_for(
        MultiGranter(signers=[w.a[2], w.b[2], w.c[2]], threshold=2),
    )
    tree = _FakeTree({group_path(real.compute_hash()): other.compute_hash()})
    assert not w.withdraw(w.root, w.b[2], tree=tree).authorized


def test_a_constituent_below_the_root_falls_through_to_case_a():
    """`multisig.constituent_revoke_below_root_denied`, **as arch ruled it**.

    ⛔ This asserted a case-(b) **refusal**, and we argued for one (`-07-a`
    §3 (2)): letting a constituent's revoke of a link below the root fall
    through to case (a) looked like handing one of N the veto the threshold
    denies. Arch did not take it. *"Case (a) authorizes only the presented
    token's **grantee**, so the fall-through confers nothing a constituent
    does not already hold. Refusing it refuses the one legitimate case, a
    constituent that holds the link."*

    So the predicate answers *not authorized by case (b)* with no special
    reason, and the request is decided as case (a) — where bob, who is not
    the link's grantee, is refused anyway.
    """
    w = _GroupWorld()
    verdict = w.withdraw(w.below, w.b[2], tree=w.group_tree)
    assert not verdict.authorized
    assert "granter of any link" in (verdict.reason or "")


def test_a_non_constituent_cannot_withdraw_from_the_root():
    """Dave is nobody's signer. The membership test is `signers`, not
    *"anyone who can name the root"*."""
    w = _GroupWorld()
    verdict = w.withdraw(w.root, w.d[2], tree=w.group_tree)
    assert not verdict.authorized


def test_a_group_root_for_another_audience_is_not_ours_to_touch():
    """Check 3 again, through the multi-granter arm: *"a multi-granter root is
    rooted here iff this peer is its `audience`"* (§5.5 M6) — now a byte
    compare against this peer's own `system/peer` hash (rev 6)."""
    w = _GroupWorld()
    verdict = case_b_authority(
        w.root, w.b[2], w.b[0].peer_id, w.lookup, w.find_signature_by_signer,
        local_identity_hash=w.b[2],
        entity_tree=w.group_tree,
    )
    assert not verdict.authorized
    assert "audience" in (verdict.reason or "")
