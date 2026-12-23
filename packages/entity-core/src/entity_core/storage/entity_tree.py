"""URI -> Hash mutable location index.

The entity tree is one of the two storage layers in Entity Core.
It maps URIs to content hashes and is mutable (same URI can point to different hashes).

Key properties:
- Location-addressed (absolute path -> hash)
- Mutable (path can be updated to point to new content)
- Peer-namespaced (paths include /{peer_id}/ prefix)

V4 Changes:
- Hash is now bytes (algorithm byte + digest)
"""

from __future__ import annotations

from collections.abc import Callable

from entity_core.utils.ecf import Hash


class EntityTree:
    """Mutable URI -> Hash mapping.

    Maps URIs to content hashes. This is an in-memory implementation for testing.
    """

    def __init__(self, local_peer_id: str) -> None:
        """Initialize entity tree.

        Args:
            local_peer_id: This peer's ID (for URI normalization).
        """
        self.local_peer_id = local_peer_id
        self._tree: dict[str, bytes] = {}
        # Called with the absolute path of every binding that changes or is
        # removed, whoever writes it (binding-admits Am. 12 §25.1).
        self._change_listeners: list[Callable[[str], None]] = []

    def add_change_listener(self, listener: Callable[[str], None]) -> None:
        """Call ``listener(absolute_path)`` after every committed write that
        changes the bound hash, and every removal of a binding."""
        self._change_listeners.append(listener)

    def _changed(self, full_uri: str) -> None:
        for listener in self._change_listeners:
            listener(full_uri)

    def normalize_uri(self, path: str) -> str:
        """Normalize path to absolute form.

        - entity:// URI -> strip scheme, prepend / -> /{peer_id}/rest
        - Already absolute (starts with /) -> pass through
        - Anything else is peer-relative -> /{local_peer_id}/path

        ⛔ **Classification is syntactic: a path is absolute iff it begins
        with ``/``, and no segment is decoded to decide** (arch
        ``ROUTING-2026-11-09-a-…`` §2.7, backlog X-13; cut D item D-5). This
        qualified ``{X}/a`` to ``/{X}/a`` whenever ``X`` passed ``is_peer_id``,
        while the capability checker qualifies by the leading ``/`` alone — so
        a permission checked at ``/{local}/{X}/a`` wrote at ``/{X}/a``, this
        reader's cached view of X's namespace. Core §1.4's *"and no peer_id as
        its first segment"* invites it, and that clause is to be deleted.

        All paths in the location index are stored as absolute paths.

        Args:
            path: Path or URI to normalize.

        Returns:
            Absolute path (/{peer_id}/rest).
        """
        # Strip entity:// scheme, produce absolute path
        if path.startswith("entity://"):
            return "/" + path[len("entity://"):]
        # Already absolute
        if path.startswith("/"):
            return path
        # Peer-relative: prepend the local peer ID
        return f"/{self.local_peer_id}/{path}"

    def set(self, uri: str, h: Hash) -> None:
        """Map URI to hash.

        ⛔ **No path in this tree is grow-only any more** (post-`0.8.3.30` C
        items 1 and 6). The signature slots were the last reservation standing:
        *"a verified binding is never displaced"*, plus a write rule answering
        `400 signature_path_conflict`. Both are withdrawn with the permanence
        they defended — **nothing is permanent at a pointer**, so arrival order
        decides nothing, a planted entity suppresses nothing, and a write under
        `system/signature/` is governed by capability like any other path.

        A peer decides what its own tree holds. What a reader believes is
        decided by verifying what it finds there
        (:mod:`entity_core.protocol.signature_binding`).

        Args:
            uri: The URI (will be normalized).
            h: The content hash bytes.
        """
        full_uri = self.normalize_uri(uri)
        previous = self._tree.get(full_uri)
        self._tree[full_uri] = h
        if previous != h:
            self._changed(full_uri)

    def get(self, uri: str) -> Hash | None:
        """Get hash at URI.

        Args:
            uri: The URI to look up (will be normalized).

        Returns:
            The hash bytes if found, None otherwise.
        """
        full_uri = self.normalize_uri(uri)
        return self._tree.get(full_uri)

    def remove(self, uri: str) -> Hash | None:
        """Remove mapping, return old hash if any.

        Unreserved, for the reason in :meth:`set`.

        Args:
            uri: The URI to remove (will be normalized).

        Returns:
            The previous hash bytes if it existed, None otherwise.
        """
        full_uri = self.normalize_uri(uri)
        previous = self._tree.pop(full_uri, None)
        if previous is not None:
            self._changed(full_uri)
        return previous

    def all_bindings(self) -> list[tuple[str, bytes]]:
        """Return all (uri, hash) bindings in the tree.

        Used for index rebuild operations.

        Returns:
            List of (uri, hash_bytes) tuples.
        """
        return list(self._tree.items())

    def paths_for_hash(self, h: bytes) -> list[str]:
        """Return all URIs currently bound to hash `h`.

        Reverse of `get()`. Used by `CapTokenScope`'s content-face per
        EXTENSION-NETWORK §6.5.6: a hash is in serve-scope iff some
        in-scope tree path binds to it. The same path index used by
        §6.4.2 Hash Tree Presence — there is no separate content-side
        ACL.

        v1 walks `_tree.items()` linearly. The served namespace is
        bounded in practice (operator-curated cap scope), so a linear
        walk over the namespace prefix is the right shape. A reverse
        index lands when validate-peer-perf surfaces a hot path.

        Args:
            h: The content hash bytes to look up.

        Returns:
            Sorted list of URIs bound to `h` (empty if none).
        """
        return sorted(uri for uri, bound in self._tree.items() if bound == h)

    def list_prefix(self, prefix: str) -> list[str]:
        """List all URIs with given prefix.

        Args:
            prefix: The prefix to match (will be normalized).

        Returns:
            List of matching full URIs.
        """
        full_prefix = self.normalize_uri(prefix)
        return sorted([uri for uri in self._tree if uri.startswith(full_prefix)])

    def __len__(self) -> int:
        """Return number of URIs in tree."""
        return len(self._tree)

    def __contains__(self, uri: str) -> bool:
        """Support 'uri in tree' syntax."""
        return self.get(uri) is not None

