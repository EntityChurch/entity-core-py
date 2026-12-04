"""Fault injection for the store, so a store-failure row is written against
an injected failure and never from one kernel's observed behaviour (-K §8).

py's tree and content store are in memory and cannot fail a read or a write,
so without this every S-2 row is vacuous here. Each helper patches ONE
instance's method for the duration of a ``with`` block and restores it after:

* :func:`failing_tree_reads` — ``EntityTree.get`` raises
  :class:`~entity_core.storage.errors.StoreReadError` for a matching path;
* :func:`failing_listing` — ``list_prefix`` / ``all_bindings`` raise for a
  matching prefix (a listing whose read fails is not an empty listing,
  DRAFT 2 §11.1);
* :func:`failing_content_reads` — ``ContentStore.get`` raises for a matching
  hash;
* :func:`refused_emits` — ``EmitPathway.emit`` answers a matching path the
  way a cascade-depth refusal does, ``hash=None, status=503``, binding
  nothing.

``StoreReadError`` is the channel a backend that can fail raises through
(``entity_core/storage/errors.py``); a site that catches it, or that maps a
``None`` it produced to *absent*, is the defect these rows find.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any

from entity_core.storage.emit import EmitResult
from entity_core.storage.errors import StoreReadError


@contextmanager
def _patched(obj: Any, name: str, replacement: Callable[..., Any]) -> Iterator[None]:
    had_own = name in vars(obj)
    original = vars(obj).get(name)
    setattr(obj, name, replacement)
    try:
        yield
    finally:
        if had_own:
            setattr(obj, name, original)
        else:
            delattr(obj, name)


@contextmanager
def failing_tree_reads(tree: Any, fails: Callable[[str], bool]) -> Iterator[None]:
    """``tree.get(uri)`` raises for every normalized ``uri`` ``fails`` picks."""
    real = tree.get

    def get(uri: str) -> Any:
        if fails(tree.normalize_uri(uri)):
            raise StoreReadError(f"injected: the read of {uri} did not complete")
        return real(uri)

    with _patched(tree, "get", get):
        yield


@contextmanager
def failing_listing(tree: Any, fails: Callable[[str], bool]) -> Iterator[None]:
    """``list_prefix(p)`` raises when ``fails(normalized p)``; ``all_bindings()``
    raises when ``fails("")`` (it lists everything)."""
    real_list, real_all = tree.list_prefix, tree.all_bindings

    def list_prefix(prefix: str) -> list[str]:
        if fails(tree.normalize_uri(prefix)):
            raise StoreReadError(f"injected: the listing of {prefix} did not complete")
        return real_list(prefix)

    def all_bindings() -> list[tuple[str, bytes]]:
        if fails(""):
            raise StoreReadError("injected: the listing of every binding did not complete")
        return real_all()

    with _patched(tree, "list_prefix", list_prefix), _patched(tree, "all_bindings", all_bindings):
        yield


@contextmanager
def failing_content_reads(store: Any, fails: Callable[[bytes], bool]) -> Iterator[None]:
    """``store.get(h)`` raises for every hash ``fails`` picks."""
    real = store.get

    def get(h: Any) -> Any:
        if fails(bytes(h)):
            raise StoreReadError(f"injected: the read of {bytes(h).hex()[:16]} did not complete")
        return real(h)

    with _patched(store, "get", get):
        yield


@contextmanager
def refused_emits(pathway: Any, refuses: Callable[[str], bool]) -> Iterator[list[str]]:
    """``pathway.emit(uri, …)`` binds nothing and answers ``503`` for every
    normalized ``uri`` ``refuses`` picks. Yields the refused uris."""
    real = pathway.emit
    refused: list[str] = []

    def emit(uri: str, entity: Any, ctx: Any = None) -> EmitResult:
        full = pathway.entity_tree.normalize_uri(uri)
        if refuses(full):
            refused.append(full)
            return EmitResult(hash=None, status=503)
        return real(uri, entity, ctx)

    with _patched(pathway, "emit", emit):
        yield refused
