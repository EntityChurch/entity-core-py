"""The conformance anchor's `ed25519-strict` corpus, driven row by row.

Core §7.3 (post-`0.8.3.30` C item 7) rules the Ed25519 refusal set **exactly**,
in both directions: a verifier that refuses more is as non-conformant as one
that refuses less. Eleven vectors span the set, and two of them are
*accept* rows — the control, and a **mixed-order `A` whose cofactorless
equation holds**, which no subgroup check may refuse.

⛔ **This file reads a SIBLING repository and therefore skips at RUNTIME, never
at collection.** The canonical `make test` runs in a container that cannot see
the sibling tree, and a collection-time skip hides the row from the count
instead of reporting it as unmeasured.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from entity_core.crypto.signing import public_key_from_bytes, verify_signature
from entity_core.crypto.strict import ed25519_strict_prechecks

#: The corpus lives in the conformance anchor's generator tree. Cited by path
#: because it is not guessable, and read-only: this repo never writes a sibling.
_CORPUS = (
    Path(__file__).resolve().parents[2].parent
    / "entity-core-keystone"
    / "protocol-generator"
    / "shared"
    / "test-vectors"
    / "ed25519-strict"
    / "ed25519-strict-vectors.json"
)


def _vectors() -> list[dict]:
    if not _CORPUS.is_file():
        pytest.skip(
            f"the conformance anchor's strict corpus is not on this host "
            f"({_CORPUS}); the row is UNMEASURED, not passing",
        )
    return json.loads(_CORPUS.read_text())["vectors"]


def test_the_corpus_is_the_eleven_vectors_the_rule_names() -> None:
    """A corpus that shrank silently would make every row below vacuous."""
    vectors = _vectors()
    assert len(vectors) == 11, [v["name"] for v in vectors]
    assert sum(1 for v in vectors if v["expect"] == "accept") == 2


def test_every_vector_gets_the_verdict_the_rule_states() -> None:
    """The whole corpus through this peer's verifier — the exact set.

    Driven through :func:`verify_signature`, the function every caller in this
    tree reaches, rather than through the pre-checks alone: the rule is about
    the answer a verification gives, and two of the refusals (``equation``) are
    the library's to produce.
    """
    for vector in _vectors():
        public_key = bytes.fromhex(vector["public_key"])
        message = bytes.fromhex(vector["message"])
        signature = bytes.fromhex(vector["signature"])
        try:
            verdict = verify_signature(
                public_key_from_bytes(public_key), message, signature,
            )
        except Exception:
            # A key the library will not even load is a refusal, which is the
            # right verdict for every encoding row and wrong for an accept one.
            verdict = False
        expected = vector["expect"] == "accept"
        assert verdict is expected, (
            f"{vector['name']}: expected {vector['expect']}, got "
            f"{'accept' if verdict else 'refuse'} — {vector['why']}"
        )


def test_each_refusal_is_attributed_to_the_check_the_corpus_names() -> None:
    """Not just *refused* — refused for the stated reason.

    ⚠ **A refusal count is not a refusal set.** A verifier that answers
    ``False`` for every vector scores the row above perfectly while refusing
    the two accept rows too; and one that refuses the right eleven for the
    wrong reasons has not implemented the rule, it has implemented a
    blocklist. The corpus names the FIRST failing check in the order
    `S`, encodings (`A` then `R`), small order (`A` then `R`), equation —
    which is this module's order, so the names line up directly.
    """
    for vector in _vectors():
        refusal = ed25519_strict_prechecks(
            bytes.fromhex(vector["public_key"]), bytes.fromhex(vector["signature"]),
        )
        expected = vector["refusal"]
        if expected in (None, "equation"):
            # Both are *nothing here refuses it*: the control and the accepted
            # mixed-order row verify, and the two `equation` rows are refused by
            # the cofactorless equation, which is not a pre-check.
            assert refusal is None, f"{vector['name']}: {refusal}"
            continue
        assert refusal is not None, f"{vector['name']} was not refused"
        assert refusal.name == expected, (
            f"{vector['name']}: refused as {refusal.name}, corpus says {expected}"
        )
