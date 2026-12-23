"""*Own code* — the one enforcement point for every write a handler's own code makes.

Core `-C` Am. 8 §14 (arch `ROUTING-2026-12-10-c-…` ruling ①, G-10c-R1): *"Only
the peer's own code is peer-level. Code a handler runs, a hook, sweep, timer or
recovery, at startup or later, dispatching or not, is that handler's, and its
writes are §6.8 Autonomous writes under its grant."* ⛔ **Security:** read the
other way, any extension writes with no check by not dispatching, often
triggered by data another party sent.

py's `EmitPathway.emit` checks no authority, and before this every hook wrote
through it directly — IDENTITY's arrival effects under a context marked as the
peer's own act, ROLE's sweep under a hand-built one, the rest under whatever
context was nearest. :class:`OwnCodePathway` is the pathway such code is handed
instead: it judges every bind and unbind **before** it reaches the store, against
the handler's grant read now from ``system/capability/grants/{pattern}`` and
verified as dispatch verifies it (``Peer._resolve_handler_grant``). A write the
grant does not cover raises :class:`OwnCodeWriteDeniedError` and nothing is written.
A handler with no grant writes nothing. Reads pass through.

**The direct tree is judged too.** Several handlers bind with
``emit_pathway.entity_tree.set`` / ``remove`` and never reach ``emit``, so the
pathway's ``entity_tree`` is a judged view as well; a proxy over ``emit`` alone
would leave those writes where they were.

**One write no grant makes legitimate for own code** (go ``own_code.go``):
under ``system/capability/revocations/`` it binds a marker at an unbound path
and never unbinds or replaces one. A marker is the only revocation authority
(core §5.1), so unbinding one restores what it revoked. A marker written by
:func:`~entity_core.capability.revocation.write_revocation_marker` is a
``revoke``, and a grant covering ``system/capability: revoke`` on its path
covers it: that is the least grant an extension that only ever adds markers
declares (ROLE R4; arch ``-10-s`` G-10g-1), and tree ``put`` there is
administration (core §6.2).

A grant that does not cover what a hook must write is a finding about the
grant (arch B-515), declared in ``entity_core.capability.builtin_scopes``,
never a reason to mark the write as the peer's.

go: ``core/handler/own_code.go`` (``OwnCodeContext``, ``OwnCode``). rust: one
pipeline bound to one handler's grant (rust ``-10-d``).
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from entity_core.capability.checking import check_path_permission

#: Where a handler's own grant is bound (``Peer._create_handler_grants``).
GRANTS_PREFIX = "system/capability/grants/"

#: Where a revocation marker is bound (core §5.1), in any namespace.
_REVOCATIONS = "system/capability/revocations/"

#: The ``EmitContext.operation`` :func:`write_revocation_marker` writes under.
REVOKE_OPERATION = "revoke"


def grant_path(pattern: str) -> str:
    return GRANTS_PREFIX + pattern


class OwnCodeWriteDeniedError(PermissionError):
    """A write a handler's own code made that its grant does not cover (core
    `-C` Am. 8 §14). Nothing was written. ``status``/``code`` are what a
    dispatching caller sees when own code runs inside its request."""

    status = 403
    code = "permission_denied"

    def __init__(self, pattern: str, path: str, why: str = "") -> None:
        self.pattern = pattern
        self.path = path
        detail = f": {why}" if why else ""
        super().__init__(
            f"own_code_write_denied: {pattern}'s grant does not cover a write at "
            f"{path}{detail} (core -C Am. 8 §14)"
        )


def _bare(path: str, local_peer_id: str) -> str:
    """``path`` without this peer's namespace, for the marker test."""
    if path.startswith("entity://"):
        path = "/" + path[len("entity://"):]
    if path.startswith("/"):
        _, _, rest = path[1:].partition("/")
        return rest
    return path


def _is_marker_path(path: str, local_peer_id: str) -> bool:
    return _bare(path, local_peer_id).startswith(_REVOCATIONS)


class _Judge:
    """The one test every own-code write passes."""

    def __init__(self, inner: Any, pattern: str) -> None:
        self._inner = inner
        self.pattern = pattern

    @property
    def _local(self) -> str:
        return self._inner.entity_tree.local_peer_id

    def grant(self) -> dict[str, Any] | None:
        """The handler's grant, verified, cached by the hash bound at its path:
        a write costs one index read, not a signature verification (go
        ``OwnCode``). A changed binding is resolved again."""
        tree = self._inner.entity_tree
        bound = tree.get(tree.normalize_uri(grant_path(self.pattern)))
        cache: dict[str, tuple[Any, Any]] = self._inner._own_code_grants
        hit = cache.get(self.pattern)
        if hit is not None and hit[0] == bound:
            return hit[1]
        resolver: Callable[[str], dict[str, Any] | None] | None = (
            self._inner.handler_grant_resolver
        )
        if resolver is None:
            # No peer has installed its resolver (yet, during build): nothing
            # is verified, so nothing is cached either.
            return None
        grant = resolver(self.pattern) if bound is not None else None
        cache[self.pattern] = (bound, grant)
        return grant

    def covers(self, path: str, operation: str | None = None) -> bool:
        grant = self.grant()
        if not grant:
            return False
        local = self._local
        if check_path_permission(
            grant, "put", path, local, "system/tree",
            granter_peer_id=local, declared_constraint_keys=frozenset(),
        ):
            return True
        return (
            operation == REVOKE_OPERATION
            and _is_marker_path(path, local)
            and check_path_permission(
                grant, "revoke", path, local, "system/capability",
                granter_peer_id=local, declared_constraint_keys=frozenset(),
            )
        )

    def bind(self, path: str, h: Any = None, operation: str | None = None) -> None:
        if not self.covers(path, operation):
            raise OwnCodeWriteDeniedError(self.pattern, path)
        if _is_marker_path(path, self._local):
            tree = self._inner.entity_tree
            current = tree.get(tree.normalize_uri(path))
            if current is not None and (h is None or bytes(current) != bytes(h)):
                raise OwnCodeWriteDeniedError(
                    self.pattern, path, "a handler's own code never replaces a revocation marker",
                )

    def unbind(self, path: str, operation: str | None = None) -> None:
        if not self.covers(path, operation):
            raise OwnCodeWriteDeniedError(self.pattern, path)
        if _is_marker_path(path, self._local):
            raise OwnCodeWriteDeniedError(
                self.pattern, path, "a handler's own code never unbinds a revocation marker",
            )


class _OwnCodeTree:
    """The tree as own code sees it: ``set``/``remove`` judged, reads through."""

    def __init__(self, inner_tree: Any, judge: _Judge) -> None:
        self._inner = inner_tree
        self._judge = judge

    def set(self, uri: str, h: Any) -> None:
        self._judge.bind(uri, h)
        self._inner.set(uri, h)

    def remove(self, uri: str) -> Any:
        self._judge.unbind(uri)
        return self._inner.remove(uri)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)

    def __contains__(self, uri: str) -> bool:
        return uri in self._inner

    def __len__(self) -> int:
        return len(self._inner)


class OwnCodePathway:
    """An :class:`~entity_core.storage.emit.EmitPathway` whose every write is
    judged against one handler's grant. Everything else is the pathway's own.

    Build one with :func:`own_code_pathway`; a hook keeps it for its life, and
    each write reads the grant bound *now*.
    """

    def __init__(self, inner: Any, pattern: str) -> None:
        # Never wrap a wrapper: the judge must read the real tree.
        while isinstance(inner, OwnCodePathway):
            inner = inner._inner
        self._inner = inner
        self._judge = _Judge(inner, pattern)
        self._tree = _OwnCodeTree(inner.entity_tree, self._judge)

    @property
    def handler_pattern(self) -> str:
        return self._judge.pattern

    @property
    def inner(self) -> Any:
        return self._inner

    @property
    def entity_tree(self) -> Any:
        return self._tree

    def covers(self, path: str, operation: str | None = None) -> bool:
        """Whether the grant bound now covers a write at ``path``."""
        return self._judge.covers(path, operation)

    def grant(self) -> dict[str, Any] | None:
        return self._judge.grant()

    def emit(self, uri: str, entity: Any, ctx: Any = None) -> Any:
        self._judge.bind(uri, entity.compute_hash(), getattr(ctx, "operation", None))
        return self._inner.emit(uri, entity, ctx)

    def emit_hash(self, uri: str, h: Any, ctx: Any = None) -> Any:
        self._judge.bind(uri, h, getattr(ctx, "operation", None))
        return self._inner.emit_hash(uri, h, ctx)

    def delete(self, uri: str, ctx: Any = None) -> Any:
        self._judge.unbind(uri, getattr(ctx, "operation", None))
        return self._inner.delete(uri, ctx)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)

    def __setattr__(self, name: str, value: Any) -> None:
        # A view, not a second pathway: state a caller sets (a re-entry
        # guard) lands on the pathway every other view and hook reads.
        if name in _OWN_SLOTS:
            object.__setattr__(self, name, value)
        else:
            setattr(self._inner, name, value)


_OWN_SLOTS = frozenset({"_inner", "_judge", "_tree"})


def real_pathway(emit_pathway: Any) -> Any:
    """The pathway an :class:`OwnCodePathway` views, or ``emit_pathway``.

    ⚠ **State keyed by pathway IDENTITY must key on this.** A proxy is a
    different object, so a ``WeakKeyDictionary`` read through one misses the
    pathway's entry (the root tracker's ``_WRITTEN``: auto-version under its
    own-code pathway read "tracking-config missing") and an entry written
    through one dies with the proxy."""
    while isinstance(emit_pathway, OwnCodePathway):
        emit_pathway = emit_pathway.inner
    return emit_pathway


def own_code_pathway(emit_pathway: Any, pattern: str) -> OwnCodePathway:
    """The pathway the handler at ``pattern``'s own code writes through."""
    return OwnCodePathway(emit_pathway, pattern)


def own_code_context(emit_pathway: Any, pattern: str, **fields: Any) -> Any:
    """A :class:`~entity_core.handlers.context.HandlerContext` for the handler
    at ``pattern``'s own code (go ``OwnCodeContext``): its writes go through an
    :class:`OwnCodePathway`, ``handler_grant`` is the grant bound now, it
    carries no caller capability, and it is **not** the peer's own act — so a
    caller-serving check it reaches refuses (``no_authority``). ``fields`` are
    the remaining context fields (``local_peer_id``, ``keypair``, …)."""
    from entity_core.handlers.context import DispatchOrigin, HandlerContext

    pathway = own_code_pathway(emit_pathway, pattern)
    fields.setdefault("local_peer_id", pathway.entity_tree.local_peer_id)
    # Own code serves no remote party; a site that has one (the merge an
    # arrival came in) passes it.
    fields.setdefault("remote_peer_id", "")
    return HandlerContext(
        handler_grant=pathway.grant() or {},
        caller_capability={},
        origin=DispatchOrigin.REQUEST,
        emit_pathway=pathway,
        handler_pattern=pattern,
        **fields,
    )
