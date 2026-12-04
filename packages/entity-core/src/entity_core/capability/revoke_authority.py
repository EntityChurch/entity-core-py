"""S-7 case (b) — a granter can revoke what it granted.

> *"`revoke` at a peer succeeds for a caller that either (a) holds a capability
> covering `system/capability:revoke` on the target, as today, or (b) **is a
> granter of a link on the target's chain at or above the target** — the
> target's own granter or any granter upstream of it — shown by the chain in
> `included`, which verifies to this peer. Case (b) needs no capability: it is
> self-certifying, and a granter can only shrink authority it conferred."*

.. rubric:: The defect, and why it had no local symptom

§6.2 said *"the caller MUST hold a cap covering `system/capability:revoke` on
the target token … A caller who is the granter of a cap they want to disavow
holds revoke authority over it naturally."* That last sentence is true **only
of the root's own operator**. A delegator B that granted C a link under A's
root holds no revoke capability at A — and A is the only verifier of that
chain — so **B could not revoke what it granted**. Nothing at B fails; the
authority simply stays live at A forever. UCAN's rule is the other way, and it
is the right one: the party that conferred a link can always withdraw it,
because it can only shrink authority it gave.

.. rubric:: Decide the case from the FORM, before any verification

go's §3.1, and it is the trap: *"the ordinary path checks `grantee == author`
and the target's expiry, and either refuses a granter's revoke before any
case-(b) logic runs."* So the branch cannot be a fallback after case (a)
fails — by then the wrong code has been chosen. The form is a `revoke` whose
`capability` **equals** its `token`, and the predicate runs exactly one
verifier.

**And the fallback direction is the opposite of the intuitive one** (rev 5,
Q-31): *"the request is decided as case (b) when that predicate holds, and
otherwise as case (a)."* A holder presenting its own token to revoke it has
the same *form* but grants nothing on it, so it falls to case (a) and is
authorized by the token's own scope — which landed §6.2 already allowed.

.. rubric:: "By signature and root" is exactly three checks (rev 5, Q-32)

1. every link's signature verifies against its `granter`;
2. each link's `granter` is its parent's `grantee`;
3. the root is rooted at this peer.

**Attenuation, caveats and expiry are deliberately NOT checked.** Revoking a
dead link is harmless and the marker is never overwritten; and *"refusing to
revoke a malformed link is the one outcome that keeps it alive."* A case-(b)
predicate that checks attenuation fails go's `revocation_by_granter_of_
widened_link` row, which exists for exactly that.

.. rubric:: Resolution integrity (rev 5, Q-17)

Each link is *"taken from `included` or the store by its parent hash and
**rehashed**, never keyed by a hash the wire supplied"* — otherwise a forged
ancestor naming the author as `granter` passes check 2 for free. That is why
this module resolves by `data.parent` and recomputes, and never reads a
`content_hash` field off the wire.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from entity_core.protocol.entity import Entity

__all__ = [
    "CaseBVerdict",
    "has_case_b_form",
    "resolve_and_rehash_chain",
    "chain_verifies_here",
    "case_b_authority",
]

REVOKE_TARGET = "system/capability"
REVOKE_OPERATION = "revoke"


@dataclass(frozen=True)
class CaseBVerdict:
    """Whether case (b) authorizes this revoke, and what it writes.

    ``kind`` distinguishes the two records S-7 keeps apart:

    * ``"marker"`` — an ordinary `system/capability/revocation`;
    * ``"withdrawal"`` — a multi-granter constituent removing **its own
      signature** from the root, which is `system/capability/withdrawal` and
      **never** a revocation. A withdrawal removes one signature from a count;
      writing a marker there would kill a K-of-N grant that still has slack,
      which is the whole point of K-of-N.

    ``root_grantee`` is the chain's root grantee, kept because a caller of
    this predicate occasionally needs to name the party a chain is rooted at.

    ⛔ **There is no ``charged_to`` and no payer any more** (rev 9). Revisions
    5 to 8 charged every case-(b) write to a party — the chain's root grantee
    for a marker, the withdrawing constituent for a withdrawal — against a
    declared quota. The quota is withdrawn with the whole chosen set (§15.1),
    and what bounds the store now is that **every record lives only as long
    as what it cancels**. A field recording who paid for a record has nothing
    left to answer.
    """

    authorized: bool
    kind: str | None = None
    root_grantee: bytes | None = None
    reason: str | None = None


def has_case_b_form(execute_dict: dict[str, Any]) -> bool:
    """Is this EXECUTE *shaped* like a case-(b) revoke?

    §3.2 requires `capability` on every non-connect EXECUTE, and in a
    case-(b) revoke it is the **target** — the link being revoked (rev 4).
    So the form is: a `revoke` on `system/capability` whose `capability`
    equals its `params.data.token`.

    Shape only. Whether the author is actually a granter is
    :func:`case_b_authority`'s question, and keeping the two apart is what
    lets a holder-revokes-own-token request fall through to case (a) instead
    of being refused.
    """
    data = execute_dict.get("data")
    if not isinstance(data, dict):
        return False
    if data.get("operation") != REVOKE_OPERATION:
        return False
    uri = data.get("uri")
    if not isinstance(uri, str) or REVOKE_TARGET not in uri:
        return False

    capability = data.get("capability")
    if not isinstance(capability, (bytes, bytearray)) or not capability:
        return False

    params = data.get("params")
    params_data = params.get("data") if isinstance(params, dict) else None
    token = params_data.get("token") if isinstance(params_data, dict) else None
    if not isinstance(token, (bytes, bytearray)) or not token:
        return False
    return bytes(capability) == bytes(token)


def resolve_and_rehash_chain(
    target: dict[str, Any],
    lookup: Any,
) -> list[dict[str, Any]] | None:
    """The target's chain, leaf first, every link **rehashed**.

    ``lookup`` maps a content hash to an entity dict (or ``None``) — the
    envelope's `included` first, then the store, as §5.2 and §5.5 resolve a
    chain.

    ⚠ **Each link's hash is recomputed and the wire's `content_hash` is
    discarded.** Q-17 is explicit about it, and the attack it closes is
    cheap: a forged ancestor that merely *claims* a hash can name the author
    as its `grantee`, which satisfies the linkage check (2) for free. Returns
    ``None`` on a cycle, an unresolvable parent, or a link whose claimed hash
    does not match its bytes.
    """
    links: list[dict[str, Any]] = []
    seen: set[bytes] = set()
    current = target
    while True:
        try:
            recomputed = Entity.from_dict(current).compute_hash()
        except Exception:
            return None
        claimed = current.get("content_hash")
        if isinstance(claimed, (bytes, bytearray)) and bytes(claimed) != recomputed:
            # The wire said one thing and the bytes say another. Not a
            # case-(b) chain: trust the bytes and refuse the claim.
            return None
        if recomputed in seen:
            return None
        seen.add(recomputed)

        link = dict(current)
        link["content_hash"] = recomputed
        links.append(link)

        parent_hash = (current.get("data") or {}).get("parent")
        if not isinstance(parent_hash, (bytes, bytearray)) or not parent_hash:
            return links
        parent = lookup(bytes(parent_hash))
        if not isinstance(parent, dict):
            return None
        current = parent


def chain_verifies_here(
    links: list[dict[str, Any]],
    *,
    local_peer_id: str,
    local_identity_hash: bytes | None,
    lookup: Any,
    entity_tree: Any,
    content_store: Any,
    included: Any = None,
) -> bool:
    """Does ``links`` verify to **this** peer by signature and root? (rev 9)

    S-7's *"by signature and root"*, the same **three** checks case (b) runs,
    extracted so that revision 9's record-lifetime rule can ask the question
    for a **case-(a)** revoke too: *"case (a) presents the chain, or the store
    holds it."*

    1. every link's signature verifies against its `granter`;
    2. each link's `granter` is its parent's `grantee`;
    3. the root is rooted at this peer.

    **Attenuation, caveats, expiry and revocation are deliberately absent**,
    as they are in case (b): this answers *"is this a chain of ours, whose
    lifetime we can therefore read"*, not *"would it authorize anything"*. A
    chain that is expired, or already revoked, still has a knowable lifetime —
    and refusing to bind its marker is the one outcome that keeps the
    authority alive.

    .. rubric:: Why the signature lookup is `_verify_signer_signature`

    Case (b) verifies against the envelope's own ``find_signature_by_signer``,
    because a case-(b) chain is always presented. A case-(a) target may
    instead be **in the store**, and S-7 says it counts *"from the store
    **with its bound signatures**"* — so the lookup here has to read
    ``included`` *and* the signer's invariant pointer, which is exactly what
    :func:`~entity_core.capability.multi_granter._verify_signer_signature`
    does and nothing else in this module does.
    """
    from entity_core.capability.multi_granter import (
        _verify_signer_signature,
        included_index,
    )
    from entity_core.capability.token import get_multi_granter
    from entity_core.crypto.identity import (
        peer_id_from_identity_entity as _peer_id_of,
    )

    if not links:
        return False
    inc = included_index(included)

    def _signed(target_hash: bytes, signer_hash: bytes) -> bool:
        return _verify_signer_signature(
            bytes(target_hash), bytes(signer_hash), entity_tree, content_store, inc,
        )

    # ----- check 3: the root is rooted at THIS peer -----
    root = links[-1]
    root_data = root.get("data") or {}
    root_granter = root_data.get("granter")
    root_multi = get_multi_granter(root_granter)
    if root_multi is not None:
        audience = root_multi.audience
        if (
            local_identity_hash is None
            or not isinstance(audience, (bytes, bytearray))
            or not audience
            or bytes(audience) != bytes(local_identity_hash)
        ):
            return False
    else:
        if not isinstance(root_granter, (bytes, bytearray)):
            return False
        root_identity = lookup(bytes(root_granter))
        if not isinstance(root_identity, dict):
            return False
        if _peer_id_of(root_identity) != local_peer_id:
            return False

    # ----- checks 1 and 2, per link -----
    for depth, link in enumerate(links):
        link_hash = link.get("content_hash")
        if not isinstance(link_hash, (bytes, bytearray)) or not link_hash:
            return False
        link_data = link.get("data") or {}
        granter = link_data.get("granter")
        link_multi = get_multi_granter(granter)

        if link_multi is not None:
            verified = sum(
                1
                for signer in link_multi.signers
                if isinstance(signer, (bytes, bytearray))
                and _signed(bytes(link_hash), bytes(signer))
            )
            if verified < link_multi.threshold:
                return False
        else:
            if not isinstance(granter, (bytes, bytearray)):
                return False
            if not _signed(bytes(link_hash), bytes(granter)):
                return False

        if depth + 1 < len(links):
            parent_grantee = (links[depth + 1].get("data") or {}).get("grantee")
            if (
                not isinstance(parent_grantee, (bytes, bytearray))
                or not isinstance(granter, (bytes, bytearray))
                or bytes(parent_grantee) != bytes(granter)
            ):
                return False

    return True


def _withdrawal_condition_met(
    root: dict[str, Any],
    local_identity_hash: bytes | None,
    entity_tree: Any,
    content_store: Any,
    included: Any,
) -> bool:
    """S-7's condition on a withdrawal: **group held, or root signed here.**

    Revision 5 accepted a pre-threshold withdrawal when *"`signers` and
    `threshold` equal a group definition the local peer holds"*, and the core
    never said what holding one **is** — two seats could not build the MUST,
    which we filed as `SA-PY-78`. It was worse than a gap: revision 5 bounded
    every chain-made durable write by the root grantee's quota on the premise
    that *"every chain rooted at this peer starts with a link this peer
    granted to a grantee it chose"*, and **before `threshold` that premise is
    false** — the attacker writes the root, so the attacker picks the
    grantee. One fresh grantee per root, one withdrawal per root, no bound.

    Revision 6 gave the clause a referent: the existing
    `system/capability/multi-granter` type bound at a fixed path. Revision 7
    then made the condition apply to **every** withdrawal and added the
    second limb: a peer signs only a held group (S-11 (1)), **so its own
    signature stands for the group** even if the operator later unbinds it.

    ⚠ **The two limbs read different sources, and that is the point** (rev 9).
    The **group** is the operator's binding and is read from durable state
    only. The peer's **own signature** is a thing only this peer's key can
    produce, so it is read from the request's view as well — see the long note
    at the call site for why, and for the divergence it closes.
    """
    from entity_core.capability.multi_granter import peer_holds_group
    from entity_core.capability.token import get_multi_granter

    multi = get_multi_granter((root.get("data") or {}).get("granter"))
    if multi is None:
        return False

    if entity_tree is not None and peer_holds_group(entity_tree, multi):
        return True

    if entity_tree is None or content_store is None:
        return False
    # ⭐ **The second limb reads the signature from the REQUEST too (rev 9),
    # and the first limb deliberately does not.** The two halves of this
    # condition are different kinds of fact and we had them on one rule.
    #
    # *"this peer holds the root's group"* is **the operator's binding**, so
    # it is answered from durable state only: a question about what we have
    # committed to, answered through the request's overlay, reads the
    # request's own request-scoped entities as committed. That is go's trap
    # and it cost them a run.
    #
    # *"or has itself signed the root"* is a **signature only this peer's key
    # can produce**. Carrying it is not forging it, so reading it from the
    # request is safe — and we had already written that argument down two
    # modules over, in `record_lifetime._signed_here_for_request`, for the
    # same signature on the same root. Applying the opposite rule here was an
    # inconsistency in our code, not a reading of the text.
    #
    # ⭐ **RULED, and this way** (rev 10, A-28, in go's own C-1 wording):
    # *has itself signed* means **a signature by this peer's key over the
    # root, verified, whether bound here or carried with the request** —
    # *"a signature that verifies against this peer's own key can only be
    # this peer's act, wherever the bytes travelled"* — and *holds the group*
    # is **durable only**. That is exactly the split below, and arch adopted
    # it after go withdrew its own T-7 advice (which had asked for the
    # durable reading of both limbs, the opposite of what go's code did).
    #
    # ⛔ **It had been a live two-reading divergence, and the gate scored us
    # red on it.** Under revision 7 the peer's signature was bound by
    # *carrying* it on the root's first use; revision 9 binds nothing
    # carried, so a durable-only read made the clause **unsatisfiable by any
    # flow that does not involve this peer's own signing act** — and
    # `multisig.withdrawal_at_threshold_kills_root` /
    # `withdrawal_with_slack_survives` have no such act: go's harness signs
    # with the peer's on-disk key. We matched go's **behaviour** against its
    # own stated advice and routed the contradiction rather than building the
    # reading that reddened two rows. **The ruling is the behaviour.**
    if signed_by_local_peer(
        entity_tree, content_store, root, local_identity_hash,
    ):
        return True
    if local_identity_hash is None:
        return False
    from entity_core.capability.multi_granter import (
        _verify_signer_signature,
        included_index,
    )

    root_hash = root.get("content_hash")
    if not isinstance(root_hash, (bytes, bytearray)) or not root_hash:
        return False
    return _verify_signer_signature(
        bytes(root_hash),
        bytes(local_identity_hash),
        entity_tree,
        content_store,
        included_index(included),
    )


def signed_by_local_peer(
    entity_tree: Any,
    content_store: Any,
    root: dict[str, Any],
    local_identity_hash: bytes | None,
) -> bool:
    """Has this peer signed ``root``, as its own tree records it?

    ⭐ **Read from the DURABLE state, never from the request's view.** This is
    go's second trap and it cost them a run (`-08-b` §4.1): a decision about
    what this peer has *already* committed to, taken through the request's own
    overlay, reads the request's own request-scoped entities as committed. The
    overlay is for resolving what the request carries; a question about what we
    have signed is answered by what we have bound.
    """
    if local_identity_hash is None:
        return False
    root_hash = root.get("content_hash")
    if not isinstance(root_hash, (bytes, bytearray)) or not root_hash:
        return False
    from entity_core.capability.multi_granter import _verify_signer_signature

    return _verify_signer_signature(
        bytes(root_hash), bytes(local_identity_hash), entity_tree, content_store,
    )


def case_b_authority(
    target: dict[str, Any],
    author_hash: bytes,
    local_peer_id: str,
    lookup: Any,
    find_signature_by_signer: Any,
    local_identity_hash: bytes | None = None,
    entity_tree: Any = None,
    content_store: Any = None,
    included: Any = None,
) -> CaseBVerdict:
    """Does case (b) authorize ``author_hash`` to revoke ``target``?

    The three checks, in order, and **nothing else**. See the module
    docstring for why attenuation, caveats, expiry and revocation are absent
    rather than merely unmentioned.

    ``local_identity_hash`` is this peer's own `system/peer` content hash —
    a multi-granter root's `audience` is compared against it by byte equality
    (rev 6). ``entity_tree`` is this peer's tree, read for the **held group**
    (S-7, rev 6): a withdrawal is accepted only where this peer holds the
    root's group or has itself signed the root (rev 7 R-4/G-5).
    """
    from entity_core.capability.delegation import _verify_signer_signed_target
    from entity_core.capability.token import get_multi_granter
    from entity_core.crypto.identity import (
        peer_id_from_identity_entity as _peer_id_of,
    )

    links = resolve_and_rehash_chain(target, lookup)
    if links is None:
        return CaseBVerdict(False, reason="target chain does not resolve")

    root = links[-1]
    root_data = root.get("data") or {}

    # ----- check 3: the root is rooted at THIS peer -----
    #
    # First, because it is the cheapest and because it is the premise the
    # whole design rests on: *"the root peer is the only verifier of a chain
    # rooted at it, so the root peer is the only place any revocation of that
    # chain needs to reach."* A chain rooted elsewhere is not ours to revoke.
    root_granter = root_data.get("granter")
    multi = get_multi_granter(root_granter)
    if multi is not None:
        # A multi-granter root is rooted here iff this peer is its `audience`
        # (§5.5 M6). Reusing the audience test keeps one answer to *"whose
        # chain is this"*. **A byte compare against this peer's own
        # `system/peer` hash** since rev 6 — the field is a `system/hash`.
        audience_hash = (
            bytes(multi.audience)
            if isinstance(multi.audience, (bytes, bytearray)) and multi.audience
            else None
        )
        if (
            local_identity_hash is None
            or audience_hash is None
            or audience_hash != bytes(local_identity_hash)
        ):
            return CaseBVerdict(
                False,
                reason=(
                    "multi-granter root's audience is not this peer's "
                    "`system/peer` (§5.5 M6, rev 6)"
                ),
            )
    else:
        if not isinstance(root_granter, (bytes, bytearray)):
            return CaseBVerdict(False, reason="root granter is not a hash")
        root_identity = lookup(bytes(root_granter))
        if not isinstance(root_identity, dict):
            return CaseBVerdict(False, reason="root granter does not resolve")
        if _peer_id_of(root_identity) != local_peer_id:
            return CaseBVerdict(
                False, reason="chain is not rooted at this peer",
            )

    # ⭐ **A WITHDRAWAL IS DECIDED HERE, BEFORE THE THRESHOLD COUNT** — S-7:
    # *"a withdrawal does not wait for the root to reach `threshold`."*
    #
    # ⛔ **The threshold count was check 1's signature test for a
    # multi-granter root, so a pre-threshold withdrawal was refused before
    # the withdrawal arm was ever reached.** We filed that as `SA-PY-78`
    # (*"our case-(b) predicate runs the threshold count as its signature
    # check, so a root below `threshold` fails before the withdrawal arm is
    # reached"*) and go reported the identical behaviour for the identical
    # reason. Arch's answer was to give the fourth condition a referent, not
    # to accept the refusal — so the count has to move out of the way, and
    # the rationale is specific: *"a constituent who signed during the
    # approval window and then learns the coordinator is compromised must be
    # able to withdraw before the last signature arrives."* That is the
    # window the feature exists for.
    #
    # S-7's four conditions, and **nothing about `threshold`**: `audience` is
    # the local peer (checked above), the author is in `signers`, the
    # author's own signature on the root verifies, and this peer holds the
    # root's group or has itself signed it (rev 6 #2 / rev 7 R-4).
    if multi is not None and len(links) == 1 and any(
        isinstance(s, (bytes, bytearray)) and bytes(s) == author_hash
        for s in multi.signers
    ):
        author_sig = find_signature_by_signer(root["content_hash"], author_hash)
        author_identity = lookup(author_hash)
        if author_sig is None or author_identity is None:
            return CaseBVerdict(
                False,
                reason=(
                    "a withdrawal needs the withdrawing constituent's own "
                    "signature on the root to verify (S-7)"
                ),
            )
        if not _verify_signer_signed_target(
            root["content_hash"], author_hash, author_sig, author_identity,
        ):
            return CaseBVerdict(
                False,
                reason=(
                    "the withdrawing constituent's signature on the root does "
                    "not verify (S-7)"
                ),
            )
        if not _withdrawal_condition_met(
            root, local_identity_hash, entity_tree, content_store, included,
        ):
            return CaseBVerdict(
                False,
                reason=(
                    "a withdrawal needs this peer to hold the root's group "
                    "(bound at `system/capability/multi-granters/{hex}`) or "
                    "to have signed the root itself; a root with neither "
                    "confers nothing here (S-7, rev 6/7)"
                ),
            )
        return CaseBVerdict(
            True,
            kind="withdrawal",
            root_grantee=(
                bytes(root_data["grantee"])
                if isinstance(root_data.get("grantee"), (bytes, bytearray))
                and root_data.get("grantee")
                else None
            ),
        )

    # ----- check 1: every link's signature verifies against its `granter` --
    # ----- check 2: each link's `granter` is its parent's `grantee` ---------
    for depth, link in enumerate(links):
        link_hash = link["content_hash"]
        link_data = link.get("data") or {}
        granter = link_data.get("granter")

        link_multi = get_multi_granter(granter)
        if link_multi is not None:
            # A multi-granter link's signature check is its threshold count
            # over the presented signatures. Below the root this cannot
            # happen (multi-granter caps are root-only, M3) so it only runs
            # at `depth == len(links) - 1`.
            verified = 0
            for signer in link_multi.signers:
                if not isinstance(signer, (bytes, bytearray)):
                    continue
                identity = lookup(bytes(signer))
                sig = find_signature_by_signer(link_hash, bytes(signer))
                if identity is None or sig is None:
                    continue
                if _verify_signer_signed_target(
                    link_hash, bytes(signer), sig, identity,
                ):
                    verified += 1
            if verified < link_multi.threshold:
                return CaseBVerdict(
                    False,
                    reason=(
                        f"multi-granter root has {verified} verified "
                        f"signature(s), threshold {link_multi.threshold}"
                    ),
                )
        else:
            if not isinstance(granter, (bytes, bytearray)):
                return CaseBVerdict(
                    False, reason=f"link at depth {depth} has no granter hash",
                )
            identity = lookup(bytes(granter))
            sig = find_signature_by_signer(link_hash, bytes(granter))
            if identity is None or sig is None:
                return CaseBVerdict(
                    False,
                    reason=(
                        f"link at depth {depth} has no resolvable signature "
                        "by its granter"
                    ),
                )
            if not _verify_signer_signed_target(
                link_hash, bytes(granter), sig, identity,
            ):
                return CaseBVerdict(
                    False,
                    reason=f"link at depth {depth} signature does not verify",
                )

        # Linkage: this link's granter is its parent's grantee.
        if depth + 1 < len(links):
            parent_grantee = (links[depth + 1].get("data") or {}).get("grantee")
            if (
                not isinstance(parent_grantee, (bytes, bytearray))
                or not isinstance(granter, (bytes, bytearray))
                or bytes(parent_grantee) != bytes(granter)
            ):
                return CaseBVerdict(
                    False,
                    reason=(
                        f"linkage broken at depth {depth}: granter is not the "
                        "parent's grantee"
                    ),
                )

    root_grantee = root_data.get("grantee")
    root_grantee_bytes = (
        bytes(root_grantee)
        if isinstance(root_grantee, (bytes, bytearray)) and root_grantee
        else None
    )

    # ----- is the author a granter at or above the target? -----
    #
    # ``links[0]`` IS the target, so "at or above" means the target's own
    # granter or any granter upstream of it — i.e. the `granter` field of
    # any link on the chain.
    for link in links:
        granter = (link.get("data") or {}).get("granter")
        link_multi = get_multi_granter(granter)

        if link_multi is not None:
            # **A constituent is a granter of the root only to withdraw its
            # own signature** (rev 5, Q-11), and the withdrawal is decided
            # **above**, before the threshold count — see the block headed
            # *"a withdrawal is decided here"*. Reaching this point means
            # either the author is not a constituent, or the target is
            # **below** the root.
            #
            # ⛔ **The second case returned a refusal, and arch did not take
            # it.** We argued (our `-07-a` §3 (2)) that the fall-through to
            # case (a) would hand one of N the veto the threshold denies. The
            # ruling: *"case (a) authorizes only the presented token's
            # **grantee**, so the fall-through confers nothing a constituent
            # does not already hold. Refusing it refuses the one legitimate
            # case, a constituent that holds the link."* So it falls through
            # — and a constituent that is not the link's grantee is still
            # refused, by case (a).
            continue

        if isinstance(granter, (bytes, bytearray)) and bytes(granter) == author_hash:
            # ⚠ A holder presenting its **own** token has the same *form* and
            # grants nothing on it, so it does not reach here — its
            # `grantee` is the author, not its `granter`. That request falls
            # to case (a) and is authorized by the token's own scope, which
            # is Q-31's ruling and landed §6.2's own allowance.
            return CaseBVerdict(
                True,
                kind="marker",
                root_grantee=root_grantee_bytes,
            )

    return CaseBVerdict(
        False,
        reason=(
            "author is not a granter of any link at or above the target"
        ),
    )
