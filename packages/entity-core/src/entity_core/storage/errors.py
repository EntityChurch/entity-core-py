"""Store failures, typed so the dispatcher can answer them as what they are.

Core §3.3's ``500`` row (as amended by -K DRAFT 2 §11.1): *"``storage_error`` — a
content-store or tree bind, unbind or read failed. A store failure is this code,
never an answer of absence (``404``), and never a listing missing what the store
could not read."*

The in-memory tree cannot fail a read partway, so nothing in py raises
:class:`StoreReadError` today. It is the channel a backend that can (a persistent
mirror, a paged index) raises through: a listing walk does not catch it, so the
walk ends with the dispatcher's ``500 storage_error`` and never with a shorter
``200``.
"""

from __future__ import annotations


class StorageError(Exception):
    """A store operation failed. The dispatcher answers ``status``/``code``."""

    def __init__(self, message: str, *, status: int = 500, code: str = "storage_error") -> None:
        super().__init__(message)
        self.status = status
        self.code = code


class StoreReadError(StorageError):
    """A tree or content-store read did not complete."""
