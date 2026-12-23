"""What a tracked root leaves out — one set, read by every road that builds one.

`PROPOSAL-A-TRACKED-ROOT-LEAVES-OUT-WHAT-ITS-OWN-WRITES-MOVE-AND-BOTH-ROADS-
LEAVE-OUT-THE-SAME-SET` §2, DRAFT 1 for build (arch `-15-c` §5, go G-14g-1):

    A tracked root summarizes every binding under its prefix except, in the
    prefix's own namespace and in every namespace it holds:
    `system/tree/root` and every path under it; `system/history/` and every
    path under it; `system/peer/published-root`; and a `system/signature/`
    binding whose entity signs a published-root entity (a signature over
    anything else is content). A removal is judged by the hash it removes.
    The incremental road and the full build leave out the same set, decided
    by path, never by which handler wrote the binding.

⛔ py left out only its own root output (and the publisher skipped its own
two writes by tag), so py summarized `system/history/` on both roads: for one
tree under `system/` py published a different root from go and rust. go's
defect was the other half: its incremental road skipped by tag and its full
build could not see a tag, so a rebuild held every history head at the value
it had then, and a closure-scoped tree face 404'd it under a stable root.

The two roads here are the TREE root tracker (`entity_handlers.root_tracker`)
and the published root (`Peer.publish_root` and `PublishedRootRepublisher`).
"""

from __future__ import annotations

from typing import Any

#: `system/peer/published-root`'s entity type (`entity_core.peer.published_root`).
_PUBLISHED_ROOT_TYPE = "system/peer/published-root"
_SIGNATURE_TYPE = "system/signature"


def _namespace_relative(uri: str) -> str | None:
    """``/{namespace}/{rest}`` → ``rest``; ``None`` for a URI with no namespace."""
    if not uri.startswith("/"):
        return None
    parts = uri.split("/", 2)
    return parts[2] if len(parts) == 3 else None


def summary_excludes(uri: str, h: bytes | None, content_store: Any) -> bool:
    """Whether the binding of ``h`` at absolute ``uri`` is left out of every
    tracked root. ``h`` is the hash bound (or, for a removal, the hash it
    removes); only the signature arm reads it."""
    rest = _namespace_relative(uri)
    if rest is None:
        return False
    if rest == "system/tree/root" or rest.startswith("system/tree/root/"):
        return True
    if rest.startswith("system/history/"):
        return True
    if rest == "system/peer/published-root":
        return True
    if rest.startswith("system/signature/") and h is not None:
        sig = content_store.get(h)
        if sig is None or sig.type != _SIGNATURE_TYPE:
            return False
        target = (sig.data or {}).get("target")
        signed = content_store.get(target) if isinstance(target, (bytes, bytearray)) else None
        return signed is not None and signed.type == _PUBLISHED_ROOT_TYPE
    return False


def summary_change(
    uri: str, kind_deleted: bool, h: bytes | None, previous: bytes | None, content_store: Any,
) -> str | None:
    """What one change does to a tracked root: ``"put"``, ``"remove"`` or
    ``None`` (nothing). A removal is judged by the hash it removes; a rebind
    from a summarized value to an excluded one removes the old one."""
    if kind_deleted:
        return None if summary_excludes(uri, previous, content_store) else "remove"
    if not summary_excludes(uri, h, content_store):
        return "put"
    if previous is not None and not summary_excludes(uri, previous, content_store):
        return "remove"
    return None
