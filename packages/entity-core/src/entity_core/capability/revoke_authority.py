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

    ``root_grantee`` is who the durable write is charged against (rev 5): not
    the revoker. One holder of a delegable capability can mint links to fresh
    keys offline without limit, and each fresh key is a granter of its own
    children — so a per-revoker quota bounds nothing. Every chain rooted here
    starts with a link **this peer granted to a grantee it chose**.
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


def case_b_authority(
    target: dict[str, Any],
    author_hash: bytes,
    local_peer_id: str,
    lookup: Any,
    find_signature_by_signer: Any,
) -> CaseBVerdict:
    """Does case (b) authorize ``author_hash`` to revoke ``target``?

    The three checks, in order, and **nothing else**. See the module
    docstring for why attenuation, caveats, expiry and revocation are absent
    rather than merely unmentioned.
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
        # (§5.5 M6, rev 4). Reusing the audience test keeps one answer to
        # *"whose chain is this"*.
        if multi.audience != local_peer_id:
            return CaseBVerdict(
                False,
                reason=(
                    f"multi-granter root's audience is {multi.audience}, not "
                    f"this peer"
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
            # own signature** (rev 5, Q-11). Alone it conferred nothing, and
            # letting one of N revoke below a K-of-N root gives one of N a
            # veto the threshold exists to deny.
            if not any(
                isinstance(s, (bytes, bytearray)) and bytes(s) == author_hash
                for s in link_multi.signers
            ):
                continue
            if len(links) != 1:
                # The author is a constituent of the group root and the
                # target is **below** it (``links[0]`` is the target, so the
                # target IS the root only on a one-link chain):
                # `403 capability_denied`.
                return CaseBVerdict(
                    False,
                    reason=(
                        "a constituent may withdraw its own signature from "
                        "the group root and may not revoke a link below it "
                        "(S-7, rev 5)"
                    ),
                )
            return CaseBVerdict(
                True, kind="withdrawal", root_grantee=root_grantee_bytes,
            )

        if isinstance(granter, (bytes, bytearray)) and bytes(granter) == author_hash:
            # ⚠ A holder presenting its **own** token has the same *form* and
            # grants nothing on it, so it does not reach here — its
            # `grantee` is the author, not its `granter`. That request falls
            # to case (a) and is authorized by the token's own scope, which
            # is Q-31's ruling and landed §6.2's own allowance.
            return CaseBVerdict(
                True, kind="marker", root_grantee=root_grantee_bytes,
            )

    return CaseBVerdict(
        False,
        reason=(
            "author is not a granter of any link at or above the target"
        ),
    )
