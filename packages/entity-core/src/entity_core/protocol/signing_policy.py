"""S-11 — the signing invariant, and the one list it turns on.

> **A key signs a statement only as its holder's own decision `[MUST]`.** *"A
> peer's identity key signs only (a) the content hash of an ECF entity and (b)
> the domain-tagged inputs a specification names, each beginning with an ASCII
> tag. **A signer is never handed a bare hash:** it obtains the entity, decodes
> it, recomputes its content hash, checks its type, and decides from the
> decoded fields, under its own policy, that it makes this statement."*

.. rubric:: Why this module is small, and why it exists at all

**This peer exposes no operation that signs an entity supplied by its
caller.** Every signing site builds the entity it signs, in the same function,
and `test_s11_no_signing_oracle.py` holds that mechanically. So there is no
runtime guard to install yet: the rule is satisfied by construction.

What is missing without this module is the **list**. S-11 names five
authority-bearing types that may be signed *only by the signer's own act*,
and the day someone builds a co-sign surface they will re-derive that list
from the proposal — which is where one gets dropped. A list the repo holds,
with a test pinning it, is cheaper than the sweep that finds the omission.

.. rubric:: What makes a type authority-bearing

Each of the five is a statement whose *existence* confers something, so
signing one on someone else's behalf gives away authority rather than
attesting to a fact:

* a **session proof** authenticates a live session — signable only for a
  session whose `binding` is the signer's own `h`;
* a **peer revocation** ends a key — signable only of the signer's own key;
* an **EXECUTE** / **EXECUTE_RESPONSE** acts — signable only as the author;
* a **capability** grants — signable only as the granter, from its own policy.

.. rubric:: The one exception, and why it is narrow

A **multi-granter constituent** (§3.6, §5.5) may sign a capability it did not
build. The five conditions are all in S-11, and condition (1) is the one that
carries the weight: the `signers` set and `threshold` must equal a group
definition the constituent holds **locally**, never one taken from the
request. *"Checking only 'my hash is in `signers`' lets a coordinator pad the
set with keys it holds and make the capability valid at the victim with one
honest signature."*

.. rubric:: Domain separation, and why a tagged input is never a hash

S-11: *"domain separation between entity signatures is by type, which is
inside the hashed bytes; format codes `0x20`–`0x7E` are reserved and never
allocated, so a tagged input is never a content hash."* That reservation is
what lets a specification name a domain-tagged input (S-14's
`"entity-core/ed25519-next"` is the first) without it ever colliding with
something a signer would mistake for an entity hash.
"""

from __future__ import annotations

__all__ = ["AUTHORITY_BEARING_TYPES", "TAGGED_INPUT_RESERVED_RANGE"]

#: The five types S-11 names. A path that signs an entity taken from a caller
#: MUST refuse these, with the multi-granter constituent as the single
#: exception (K-16, K-16b).
AUTHORITY_BEARING_TYPES: frozenset[str] = frozenset({
    "system/protocol/connect/session-proof",
    "system/peer/revocation",
    "system/protocol/execute",
    "system/protocol/execute-response",
    "system/capability/token",
})

#: Format codes `0x20`–`0x7E` are reserved and never allocated, so a
#: domain-tagged signing input — which begins with an ASCII tag — can never be
#: mistaken for a content hash. The range is the mechanism behind S-11's
#: *"a tagged input is never a content hash"*, and it is recorded here
#: because the constraint lives in two places otherwise (§1.5's allocation
#: table and this rule) with nothing joining them.
TAGGED_INPUT_RESERVED_RANGE: range = range(0x20, 0x7F)
