"""`HttpPollClient._verified` — a fetched body is checked against the hash it
was asked for, in that hash's own format, and the hash is then TRUSTED (§1.8).

The cohort gate's `peer_issued.v1_resolve_happy_path` and
`v5_precede_offline_identical_verify` failed at a SHA-384 home only: a binding
fetched by its SHA-256 hash was decoded with no `content_hash`, so the next
`compute_hash()` recomputed it under this peer's default — a 49-byte name its
signature (which targets the 33-byte one) never matches.
"""

from __future__ import annotations

import contextlib

import pytest

from entity_core.peer.http_poll_client import HttpPollClient, HttpPollError
from entity_core.utils.ecf import (
    ALG_ECFV1_SHA256,
    ALG_ECFV1_SHA384,
    compute_ecf_hash,
    ecf_encode,
    get_default_hash_algorithm,
    set_default_hash_algorithm,
)


@contextlib.contextmanager
def _home(code: int):
    previous = get_default_hash_algorithm()
    set_default_hash_algorithm(code)
    try:
        yield
    finally:
        set_default_hash_algorithm(previous)


_OBJ = {"type": "test/doc", "data": {"name": "resolve-1"}}
_BODY = ecf_encode(_OBJ)


@pytest.mark.parametrize("home", [ALG_ECFV1_SHA256, ALG_ECFV1_SHA384])
@pytest.mark.parametrize("fmt", [ALG_ECFV1_SHA256, ALG_ECFV1_SHA384])
def test_a_verified_entity_keeps_the_hash_it_was_fetched_by(home, fmt):
    h = compute_ecf_hash(_OBJ, fmt)
    with _home(home):
        client = HttpPollClient("http://127.0.0.1:1")
        entity = client._verified(h, _BODY)
        assert entity.compute_hash() == h, "§1.8: a validated hash is trusted, never recomputed"
        assert client.cs.get(h) is not None, "cached under the name it was fetched by"


@pytest.mark.parametrize("fmt", [ALG_ECFV1_SHA256, ALG_ECFV1_SHA384])
def test_a_body_that_does_not_hash_to_the_name_is_refused(fmt):
    h = compute_ecf_hash(_OBJ, fmt)
    tampered = ecf_encode({"type": "test/doc", "data": {"name": "resolve-2"}})
    with pytest.raises(HttpPollError) as exc:
        HttpPollClient("http://127.0.0.1:1")._verified(h, tampered)
    assert exc.value.code == "content_hash_mismatch"


def test_a_name_in_an_unsupported_format_is_refused_not_guessed():
    h = bytes([0x7F]) + b"\x00" * 32
    with pytest.raises(HttpPollError):
        HttpPollClient("http://127.0.0.1:1")._verified(h, _BODY)
