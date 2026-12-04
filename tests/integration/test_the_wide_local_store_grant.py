"""`create_full_access_grant` still reaches across peers — and the default
self-grant it was split from is **gone**.

⚠ **This file asserted the §6.2 default self-grant's pinned shape**, and
revision 14 deletes the paragraph that pinned it (*Default self-grant shape
(normative, 0.8.2.3)*) along with its three rationale paragraphs. What those
rows asserted, kept here because the reasoning is what a reader needs when
they wonder why the two helpers were ever separate:

* **`peers` omitted, not wildcarded.** §5.2 Dimension 4 defaults an absent
  `peers` to `{include: [local_peer_id]}` **and still checks it**, so the
  whole network bound lived there. The spec called `peers: ["*"]` —
  what this repo shipped via `create_full_access_grant` — *"specifically
  wrong … the one direction that must not be widened"*: it authorizes
  sub-dispatch at *foreign peers'* handlers under a grant nobody minted for
  that purpose.
* **`resources: ["/*/*"]`, spanning namespaces.** A peer's store is one local
  address space keyed by peer id (§1.4), so `/{them}/…` names a **local**
  region holding that peer's cached or mirrored data. A proposal to narrow it
  to `/{local}/*` was withdrawn at 0.8.2.3 — it closed no hole and broke the
  common follow-mirror write.
* **`handlers` and `operations` open.** Which is the whole reason the default
  is now deleted: *"a grant no one asked for is fail-open."*

⭐ **The split itself was right and outlived the thing it split from.**
`create_full_access_grant` is still the correct shape for the two surfaces
that genuinely reach across peers — the debug-mode grants handed to
connecting peers, and the extension execute pathway that delivers
notifications to remote subscribers. Folding three authorities into one
helper is how the wrong one gets widened, and that argument is unaffected by
S-15.

What each built-in declares now lives in
`entity_core.capability.builtin_scopes`, with
`tests/unit/test_s15_no_default_self_grant.py` holding the rules.
"""

from __future__ import annotations

from entity_core.capability.grant import (
    create_full_access_grant,
)


class TestTheHelperItWasSplitFrom:
    def test_full_access_still_reaches_across_peers(self):
        """`create_full_access_grant` keeps `peers: ["*"]`, and must.

        It serves two surfaces where cross-peer reach IS the point — the
        debug-mode grants handed to connecting peers, and the extension
        execute pathway that delivers notifications to remote subscribers.
        The bug was one helper carrying three different authorities, so this
        row pins the split: a later "consolidation" back onto one function
        re-widens the ceiling silently.
        """
        assert any(
            g.to_dict().get("peers", {}).get("include") == ["*"]
            for g in create_full_access_grant()
        ), "the open-access helper lost its cross-peer reach"
