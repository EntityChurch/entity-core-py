"""⛔ A-67 §15.5: a content-mode `write` reads a blob by hash, so it admits as
`-L` Amendment 5 item 3 says, or answers as not held.

A `write` naming `content` reassembled the blob from the store by its hash,
so *"a caller holding `write` can put any blob this peer holds into a file it
can read."* The blob and every chunk it lists now admit only when supplied in
`included`, or bound at `system/content/{hex(H)}` with `get` of that leaf in
`system/content`'s frame; otherwise `404 content_not_found` and nothing is
written. go's row: `local_files.write_content_mode_held_not_admitted`.

Every row in `test_host_filesystem_handler.py` runs with no presented capability
(the peer's own act), which -L does not judge — which is why none of them saw
this. These run as a principal.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

from entity_core.handlers.context import HandlerContext
from entity_core.protocol.entity import Entity
from entity_handlers.content.chunking import build_blob
from entity_handlers.host_filesystem import HOST_FILESYSTEM_HANDLER_PATTERN
from tests.unit.test_host_filesystem_handler import _Env, _make_env


def _g(handlers: list[str], resources: list[str], ops: list[str], exclude=None) -> dict:
    res: dict = {"include": resources}
    if exclude:
        res["exclude"] = exclude
    return {"handlers": {"include": handlers}, "resources": res, "operations": {"include": ops}}


def _cap(env: _Env, *, content_exclude: list[str] | None = None) -> dict:
    return {"grants": [
        _g([HOST_FILESYSTEM_HANDLER_PATTERN], [env.prefix, f"{env.prefix}*"], ["*"]),
        _g(["system/content"], ["system/content", "system/content/*"], ["get"], content_exclude),
    ]}


def _write(env: _Env, path: str, params: dict, *, cap: dict | None, included=None) -> dict:
    target = f"{env.prefix}{path}"
    ctx = HandlerContext(
        local_peer_id=env.keypair.peer_id,
        remote_peer_id="caller",
        handler_grant={},
        caller_capability=cap or {},
        caller_capability_granter_peer_id=env.keypair.peer_id,
        emit_pathway=env.pathway,
        handler_pattern=HOST_FILESYSTEM_HANDLER_PATTERN,
        resource_targets=[target],
        keypair=env.keypair,
        included=included,
    )
    return asyncio.run(env.handler_fn(target, "write", params, ctx))


def _held_blob(env: _Env, body: bytes) -> tuple[bytes, list[Entity], Entity]:
    """A blob and its chunks the peer holds, bound nowhere (someone else's)."""
    result = build_blob(body)
    store = env.pathway.content_store
    for chunk in result.chunks:
        store.put(chunk)
    store.put(result.blob)
    return result.blob.compute_hash(), list(result.chunks), result.blob


def _bind(env: _Env, *entities: Entity) -> None:
    for e in entities:
        h = e.compute_hash()
        env.pathway.emit_hash(f"system/content/{bytes(h).hex()}", h)


def _supplied(*entities: Entity) -> dict:
    return {e.compute_hash(): e.to_dict(include_hash=True) for e in entities}


def test_a_held_unsupplied_unbound_blob_is_content_not_found(tmp_path):
    env = _make_env(tmp_path)
    h, _chunks, _blob = _held_blob(env, b"someone else's bytes\n")
    r = _write(env, "x.txt", {"content": h}, cap=_cap(env))
    assert (r["status"], r["result"]["data"]["code"]) == (404, "content_not_found"), r
    assert not (Path(env.fs_root) / "x.txt").exists(), "nothing is written"


def test_control_the_same_blob_supplied_is_written(tmp_path):
    env = _make_env(tmp_path)
    body = b"mine to send\n"
    h, chunks, blob = _held_blob(env, body)
    r = _write(env, "x.txt", {"content": h}, cap=_cap(env), included=_supplied(blob, *chunks))
    assert r["status"] == 200, r
    assert (Path(env.fs_root) / "x.txt").read_bytes() == body


def test_bound_and_readable_in_system_content_is_written(tmp_path):
    env = _make_env(tmp_path)
    body = b"ingested where I can read\n"
    h, chunks, blob = _held_blob(env, body)
    _bind(env, blob, *chunks)
    r = _write(env, "x.txt", {"content": h}, cap=_cap(env))
    assert r["status"] == 200, r
    assert (Path(env.fs_root) / "x.txt").read_bytes() == body


def test_bound_but_excluded_leaf_is_content_not_found(tmp_path):
    env = _make_env(tmp_path)
    h, chunks, blob = _held_blob(env, b"bound, not mine to read\n")
    _bind(env, blob, *chunks)
    cap = _cap(env, content_exclude=[f"system/content/{bytes(h).hex()}"])
    r = _write(env, "x.txt", {"content": h}, cap=cap)
    assert (r["status"], r["result"]["data"]["code"]) == (404, "content_not_found"), r


def test_a_supplied_blob_listing_an_unadmitted_chunk_is_content_not_found(tmp_path):
    env = _make_env(tmp_path)
    h, _chunks, blob = _held_blob(env, b"the chunk is someone else's\n")
    r = _write(env, "x.txt", {"content": h}, cap=_cap(env), included=_supplied(blob))
    assert (r["status"], r["result"]["data"]["code"]) == (404, "content_not_found"), r
    assert not (Path(env.fs_root) / "x.txt").exists()


def test_a_supplied_listed_entity_of_the_wrong_type_is_400_before_anything_persists(tmp_path):
    env = _make_env(tmp_path)
    impostor = Entity(type="test/not-a-chunk", data={"bytes": b"x"})
    blob = Entity(type="system/content/blob", data={
        "chunks": [impostor.compute_hash()], "sizes": [1], "total_size": 1,
        "chunk_size": 1048576, "chunking": 1,
    })
    r = _write(env, "x.txt", {"content": blob.compute_hash()}, cap=_cap(env),
               included=_supplied(blob, impostor))
    assert (r["status"], r["result"]["data"]["code"]) == (400, "invalid_params"), r
    assert not env.pathway.content_store.has(impostor.compute_hash())
    assert not (Path(env.fs_root) / "x.txt").exists()


def test_a_supplied_entity_under_a_key_it_does_not_hash_to_is_not_admitted(tmp_path):
    env = _make_env(tmp_path)
    h, chunks, blob = _held_blob(env, b"forged key\n")
    other = Entity(type="system/content/chunk", data={"bytes": b"other"})
    included = _supplied(blob, *chunks)
    included[chunks[0].compute_hash()] = other.to_dict(include_hash=True)
    r = _write(env, "x.txt", {"content": h}, cap=_cap(env), included=included)
    assert (r["status"], r["result"]["data"]["code"]) == (404, "content_not_found"), r
