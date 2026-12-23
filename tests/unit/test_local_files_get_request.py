"""``local/files:get-request`` serves only what the request's RESOURCE holds.

`EXTENSION-CONTENT` v3.9 §4.4 step 1 as `PROPOSAL-THE-BLOB-CARRIES-ITS-CHUNK-
SIZES-SO-A-READER-CAN-SEEK-AND-A-HANDLER-SERVES-ONLY-WHAT-THE-REQUEST-NAMES`
DRAFT 2 R2 (§2.2) states it, in `DOMAIN-LOCAL-FILES` v1.6 DRAFT 4 §3.2 / §3.5's
shape. go's row `local_files.get_request_serves_only_what_the_resource_references`
(CT-SCOPE) drives three arms, each one row here:

* **before the bind** — at resource A, naming a blob only resource B holds:
  none of B's chunks. A check against *"some file this handler manages"*
  serves them.
* **after the bind** — the caller binds, at A, an ``app/files/file`` naming
  B's blob and carries none of B's bytes: still none of B. A check against
  the tree binding at A serves them, because the caller chose what it names.
* **the control** — the same request at B is served.

Before this file the operation answered ``501``, so the first two rows passed
for the wrong reason; the control is what makes them say something.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

from entity_core.handlers.context import HandlerContext
from entity_handlers import LOCAL_FILES_HANDLER_MANIFEST
from entity_handlers.local_files import (
    LOCAL_FILES_HANDLER_PATTERN,
    LOCAL_FILES_TYPE_DEFS,
    TYPE_APP_FILE,
    TYPE_GET_REQUEST,
)
from tests.unit.test_local_files_content_mode_admits_by_l import _cap
from tests.unit.test_local_files_handler import _Env, _exec, _make_env
from tests.unit.test_local_files_reverse_write_admits_for_the_writer import _put

BODY_A = b"CT-SCOPE: the bytes at resource A"
BODY_B = b"CT-SCOPE: resource B's bytes, which a caller at A is not served"


def _get_request(env: _Env, name: str, blob_hash: bytes, hashes: list[bytes]) -> dict:
    """get-request at ``prefix + name`` as a principal granted the whole root —
    so a refusal is the handler's scoping and nothing else."""
    target = f"{env.prefix}{name}"
    ctx = HandlerContext(
        local_peer_id=env.keypair.peer_id,
        remote_peer_id="caller",
        handler_grant={},
        caller_capability=_cap(env),
        caller_capability_granter_peer_id=env.keypair.peer_id,
        emit_pathway=env.pathway,
        handler_pattern=LOCAL_FILES_HANDLER_PATTERN,
        resource_targets=[target],
        keypair=env.keypair,
    )
    params = {"type": TYPE_GET_REQUEST, "data": {"blob_hash": blob_hash, "hashes": hashes}}
    return asyncio.run(env.handler_fn(target, "get-request", params, ctx))


def _written(env: _Env, name: str, body: bytes) -> tuple[bytes, list[bytes], list[int]]:
    """A bytes-mode write; the blob's hash, chunk hashes and sizes."""
    r = asyncio.run(_exec(env, "write", target=f"{env.prefix}{name}", params={"bytes": body}))
    assert r["status"] == 200, r
    h = bytes(r["result"]["data"]["content"])
    blob = r["envelope_included"][h]["data"]
    return h, [bytes(c) for c in blob["chunks"]], list(blob["sizes"])


def _served(r: dict, chunks: list[bytes]) -> list[bytes]:
    """Which of ``chunks`` the response carries in ``included``."""
    included = r.get("envelope_included") or {}
    return [c for c in chunks if c in included]


def _code(r: dict) -> tuple[int, str | None]:
    return r["status"], (r["result"].get("data") or {}).get("code")


def _setup(tmp_path):
    env = _make_env(tmp_path)
    _written(env, "a.txt", BODY_A)
    hb, chunks_b, _ = _written(env, "b.txt", BODY_B)
    return env, hb, chunks_b


# -----------------------------------------------------------------------------
# CT-SCOPE
# -----------------------------------------------------------------------------


def test_ct_scope_control_the_request_at_b_is_served(tmp_path):
    env, hb, chunks_b = _setup(tmp_path)
    r = _get_request(env, "b.txt", hb, chunks_b)
    assert r["status"] == 200, r
    assert _served(r, chunks_b) == chunks_b
    assert r["result"]["type"] == "system/content/content-response"
    assert [bytes(h) for h in r["result"]["data"]["found"]] == chunks_b
    assert r["result"]["data"]["missing"] == []
    assert b"".join(r["envelope_included"][c]["data"]["payload"] for c in chunks_b) == BODY_B


def test_ct_scope_at_a_naming_bs_blob_serves_none_of_it(tmp_path):
    """The handler manages content referencing B's blob — at B. That is not
    the request's resource, so step 1 fails at A."""
    env, hb, chunks_b = _setup(tmp_path)
    r = _get_request(env, "a.txt", hb, chunks_b)
    assert _served(r, chunks_b) == []
    assert _code(r) == (409, "hash_mismatch"), r


def test_ct_scope_still_none_after_the_caller_binds_at_a_a_record_naming_bs_blob(tmp_path):
    env, hb, chunks_b = _setup(tmp_path)

    async def go():
        disk_a = _put(env, "a.txt", hb, len(BODY_B), cap=_cap(env))
        # Let the reverse-write listener run: it must take nothing to disk
        # (nothing was supplied, and B's blob is bound under no namespace).
        for _ in range(20):
            await asyncio.sleep(0.01)
        tree = env.pathway.entity_tree
        bound = env.pathway.content_store.get(tree.get(tree.normalize_uri(f"{env.prefix}a.txt")))
        # The probe below runs while the caller's binding is what A names —
        # or it would say nothing about a check that reads the binding.
        assert bound.type == TYPE_APP_FILE and bytes(bound.data["content"]) == hb
        assert disk_a.read_bytes() == BODY_A

    asyncio.run(go())
    r = _get_request(env, "a.txt", hb, chunks_b)
    assert _served(r, chunks_b) == []
    assert _code(r) == (409, "hash_mismatch"), r


# -----------------------------------------------------------------------------
# The rest of §3.5's table, as far as this peer builds it
# -----------------------------------------------------------------------------


def test_a_blob_the_path_no_longer_holds_is_409(tmp_path):
    """LF-CHANGED's first half: the caller named a version; the path holds another."""
    env = _make_env(tmp_path)
    h, chunks, _ = _written(env, "c.txt", b"version one")
    Path(env.fs_root, "c.txt").write_bytes(b"version two, written behind the handler")
    r = _get_request(env, "c.txt", h, chunks)
    assert _code(r) == (409, "hash_mismatch"), r
    assert _served(r, chunks) == []


def test_a_chunk_not_in_the_blob_is_400_invalid_params(tmp_path):
    env, hb, chunks_b = _setup(tmp_path)
    ha, chunks_a, _ = _written(env, "a2.txt", BODY_A + b" (another)")
    r = _get_request(env, "b.txt", hb, chunks_a)
    assert _code(r) == (400, "invalid_params"), r
    assert _served(r, chunks_a) == []


def test_no_file_is_404(tmp_path):
    env, hb, chunks_b = _setup(tmp_path)
    assert _code(_get_request(env, "absent.txt", hb, chunks_b)) == (404, "file_not_found")


def test_a_file_the_handler_has_not_indexed_is_indexed_from_the_disk(tmp_path):
    """A stat-cache miss is the handler computing its record from the disk —
    and binding nothing, since the binding is not this operation's to change."""
    env = _make_env(tmp_path)
    body = b"placed on disk by the person, never read through the bridge"
    Path(env.fs_root, "d.txt").write_bytes(body)
    from entity_handlers.content.chunking import build_blob

    built = build_blob(body)
    chunks = [c.compute_hash() for c in built.chunks]
    r = _get_request(env, "d.txt", built.blob_hash, chunks)
    assert r["status"] == 200, r
    assert _served(r, chunks) == chunks
    tree = env.pathway.entity_tree
    assert tree.get(tree.normalize_uri(f"{env.prefix}d.txt")) is None


def test_a_request_with_no_hashes_is_400_invalid_params(tmp_path):
    env, hb, _ = _setup(tmp_path)
    assert _code(_get_request(env, "b.txt", hb, [])) == (400, "invalid_params")


# -----------------------------------------------------------------------------
# Declared, so it is neither a 501 nor dropped from a session grant
# -----------------------------------------------------------------------------


def test_the_manifest_declares_get_request():
    op = LOCAL_FILES_HANDLER_MANIFEST.data["operations"]["get-request"]
    assert op == {
        "input_type": TYPE_GET_REQUEST,
        "output_type": "system/content/content-response",
    }


def test_the_input_type_is_installed(tmp_path):
    env = _make_env(tmp_path)
    (defn,) = [d for d in LOCAL_FILES_TYPE_DEFS if d["name"] == TYPE_GET_REQUEST]
    assert defn["fields"] == {
        "blob_hash": {"type_ref": "system/hash"},
        "hashes": {"array_of": {"type_ref": "system/hash"}},
    }
    tree = env.pathway.entity_tree
    assert tree.get(tree.normalize_uri(f"system/type/{TYPE_GET_REQUEST}")) is not None
