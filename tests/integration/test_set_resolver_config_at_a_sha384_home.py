"""REGISTRY §4.3 `set-resolver-config` verifies a carried `content_hash` under the
format it declares (§1.8 item 1).

C1 (the target at a SHA-384 home, the validator at the floor) answered
`v15_dispatch_config_refused` and `v16_ttl_ceiling_reread` with `400
invalid_params`: the handler compared the caller's floor hash with a hash it
computed under the home, so every floor caller's config "did not match". A
single-format run passes either way, so the row sets the home.
"""

from __future__ import annotations

import contextlib

import pytest

from entity_core.protocol.entity import Entity
from entity_core.utils.ecf import (
    ALG_ECFV1_SHA256,
    ALG_ECFV1_SHA384,
    compute_ecf_hash,
    get_default_hash_algorithm,
    set_default_hash_algorithm,
)
from tests.integration.test_registry import _call, peer  # noqa: F401 — fixture


@contextlib.contextmanager
def _home(code: int):
    prev = get_default_hash_algorithm()
    set_default_hash_algorithm(code)
    try:
        yield
    finally:
        set_default_hash_algorithm(prev)


def _config_data() -> dict:
    return {
        "resolver_chain": [{"backend_kind": "local-name", "priority": 0}],
        "pinned_bindings": [],
        "name_format_dispatch": [],
    }


def _floor_config() -> dict:
    data = _config_data()
    t = "system/registry/resolver-config"
    return {
        "type": t, "data": data,
        "content_hash": compute_ecf_hash({"type": t, "data": data}, ALG_ECFV1_SHA256),
    }


@pytest.mark.asyncio
async def test_a_floor_authored_config_is_accepted_at_a_sha384_home(peer):  # noqa: F811
    with _home(ALG_ECFV1_SHA384):
        r = await _call(peer, "set-resolver-config", {"config": _floor_config()})
        assert r["status"] == 200, r
    # Stored under the hash it was written with (byte identity, row (e)).
    stored = peer.emit_pathway.entity_tree.get(
        peer.emit_pathway.entity_tree.normalize_uri("system/registry/resolver-config"),
    )
    assert stored == _floor_config()["content_hash"]


@pytest.mark.asyncio
async def test_a_claim_that_does_not_verify_is_still_refused(peer):  # noqa: F811
    forged = _floor_config()
    forged["data"] = {**forged["data"], "resolver_chain": []}
    with _home(ALG_ECFV1_SHA384):
        r = await _call(peer, "set-resolver-config", {"config": forged})
    assert (r["status"], r["result"]["data"]["code"]) == (400, "invalid_params"), r


@pytest.mark.asyncio
async def test_an_unhashed_config_is_authored_here(peer):  # noqa: F811
    """Control: a config with no claim is authored by this peer, as before."""
    cfg = Entity(type="system/registry/resolver-config", data=_config_data())
    with _home(ALG_ECFV1_SHA384):
        r = await _call(peer, "set-resolver-config", {"config": cfg.to_dict(include_hash=False)})
    assert r["status"] == 200, r


@pytest.mark.asyncio
async def test_get_reads_back_the_config_under_the_hash_it_was_written_with(peer):  # noqa: F811
    """§4.3's read-back is the byte-identity probe (`v15` row (f)), so `get`
    answers with the stored entity, not one re-authored from its data.

    ⛔ The row above checked the binding and stopped. `get` rebuilt the result
    from `{type, data}`, which a SHA-384 home hashes under SHA-384, so C1's
    `v15_dispatch_config_refused` still failed at row (f) after the write was
    fixed: *"stored config hash ecfv1-sha384:… != the acknowledged config
    ecf-sha256:…"*."""
    with _home(ALG_ECFV1_SHA384):
        r = await _call(peer, "set-resolver-config", {"config": _floor_config()})
        assert r["status"] == 200, r
        got = await _call(peer, "get-resolver-config", {})
    assert got["status"] == 200, got
    assert got["result"].get("content_hash") == _floor_config()["content_hash"], got
    assert got["result"]["data"] == _config_data()
