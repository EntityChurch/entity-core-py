# Wire encoding, entity fidelity and the constants we put on the wire

**When to open this:** Open this before touching ECF, hashing, the CBOR codec, framing, or any literal that reaches the wire.

ECF/CBOR determinism, §1.8 byte fidelity, the hash preimage, tag policy, and the class of bug where a value we chose reaches the wire with no call site to review it.

> These entries were moved verbatim out of `AGENTS.md`. Each is a finding with a
> mechanism and, where one exists, a named enforcement point. An entry that could
> become a check should become one — and then it leaves this file.

---

- ⛔ **A KEY THAT SAYS "THIS IS MY OWN ECHO" IS THE WHOLE ENTITY'S HASH, NEVER ONE OF ITS FIELDS.**
  *2026-12-15. Enforcement point: `tests/unit/test_host_filesystem_bound_entry_a14.py::test_the_reverse_write_applies_the_entrys_flag`
  (red with the key on `content`).* The host filesystem's recent-write tracker skipped an event whose `content` was
  the one this peer had just bound. When the bound entry gained a second member (`executable`), an entry changing only
  the flag carried the same `content`, read as this peer's own echo, and never reached the disk. The tracker now
  keys on the event's `hash`. Any loop-breaker, dedup set or "already seen" cache keyed on a field silently widens
  the day the entity gains a member.

- ⭐⭐ **THE SERVE LOOP DISPATCHES ON EXCEPTION TYPE, SO THE CLASS DECIDES THE DISPOSITION — NOT ITS
  DOCSTRING.** *2026-12-01, conformance `ROUTING-2026-11-28-f-entity-core-py-five-session-rules-the-peer-breaks-at-0-8-3-40`.
  Enforcement points: `test_the_plain_binding_on_the_wire.py::test_an_empty_message_on_an_established_session_ends_it_with_no_byte`,
  `test_the_establishing_authenticate_is_judged_like_any_connect_execute.py`.*
  `PlainError`'s docstring said *"every raise here is a close, never a coded frame"*; its base was `Exception`,
  so the serve loop's generic arm answered an empty `plain` body with a signed `400` and a `CLOSE`. Separately,
  `recv_envelope` tagged `names_authenticate` on `FramingError` only, and §4.11's hash-binding cause is a
  `HashValidationError` — a different hierarchy — so an establishing `authenticate` with a mis-keyed `included`
  entry was closed unanswered. **Second instance of the hierarchy split:** `HashValidationError`'s own docstring
  records the first (an arm-(f) row that drove *"one cause of five, and the one that happens to be a
  `FramingError`"*). Same mechanism twice, different shape → **promotion candidate.** Before adding an `except` arm
  or a tag keyed on one class, list every class the receive path raises for that §4.11 / §4.0 disposition
  (`FramingError`, `HashValidationError`, `SessionTransportError` and its subclasses, `NoiseError`), and read each
  one's base, not its prose.
  ⚠ **The same week, a rule held in two copies lost one:** §4.7 step 4 ran on the established-session connect path
  and not on the establishing `authenticate`. It is now one helper, `_connect_member_refusal`, called from both.

- ⭐⭐⭐ **`Entity.from_dict(x).compute_hash()` IS A RECOMPUTE UNDER THE HOME, NOT UNDER `x`'S FORMAT — AND AT A
  SHA-384 HOME ON A SHA-256 CONNECTION IT MADE EVERY AUTHENTICATED REQUEST WE SENT A `401`.**
  *2026-11-22, answering go's G-22d-3 at go `6bd9be7f`. Fixed `271431c` at `create_authenticated_request`. Rows:
  `tests/integration/test_capability_mints_follow_the_connection_g22d3.py::test_the_peer_hands_the_handler_its_connections_format`,
  `tests/integration/test_the_wire_surface_follows_the_active_format_g22d.py`. Enforcement point for the class: **none
  yet** — the candidate is a gate test that bans `from_dict(...).compute_hash()` in `packages/` and forces a format.*
  `from_dict` keeps `{type, data}` and drops `content_hash` and the format, so `compute_hash()` falls to the process
  default. S-11's *"recompute, never read the field"* was applied with it, so the root went out at the active `0x00`
  and its signature covered the `0x01` hash. **Found by a spy on the receiver's `signature_verifies`**, which showed the
  target it verified and the targets in `included` differing in the first byte; the obvious reading was that the
  probe was wrong, and a parametrized home (SHA-256 green, SHA-384 red) is what made it a finding.
  ✅ **Its storage twin is now a check, not prose** (2026-11-23, `16fe356`): `Entity.from_dict` dropped a carried hash,
  so every keep site re-addressed received chains under the home. `from_dict` keeps a hash that verifies under its own
  format, and `tests/unit/test_a_carried_entity_keeps_its_own_format.py` holds it, including a gate banning the
  hand-rebuild spelling.
  ⚠ **The same round's other three** (response framing, the authenticate root, `capability:request`'s token) are one
  shape: a value authored with no format is authored under the home, and **every single-format run has home = active
  = floor**, so nothing short of go's PASS 9 (target at SHA-384, validator at the floor) can see any of them. Run
  PASS 9 when citing a number; `validate-complete.sh` now does.

- ⭐⭐⭐ **A CONSTANT IS INDISTINGUISHABLE FROM A CORRECT VALUE UNTIL A SECOND VALUE EXISTS —
  WHICH IS WHY A SECOND CHANNEL BINDING FOUND TWO DEFECTS ON ITS FIRST CONNECTION.**
  *2026-10-18, building `plain` (`ENTITY-CHANNEL-PLAIN` 1.1). Enforcement point:
  `tests/integration/test_the_plain_binding_on_the_wire.py`, whose last row drives `ecs`
  against a peer that serves `plain` — because the discriminator is new code on **every**
  connection.*

  The first `plain` dial failed twice, each time on a hard-coded `ecs` in a K-1 site:

  * the **dialer's first-frame check** called `first_frame_defect` without a `channel`, so it
    refused the responder's honest proof — *"the proof's `channel` is 'plain', not 'ecs'"*;
  * the **initiator's own proof** took `create_connect_authenticate_execute`'s default, so it
    asserted a binding the session was not running, and the responder refused it at the same
    arm.

  Both were K-1's **mismatch** arm — the arm that never waited for the fold and was right to
  fire. Neither is reachable with one binding, **by construction**: the value was correct for
  every connection that had ever been made.

  ⭐ **One of the two sites carried a comment PREDICTING it** — *"one registered binding today,
  so this is a constant — named rather than inlined because a second binding makes it a
  variable without making the readers wrong"* — and that foresight is why the fix was one line
  instead of a sweep. **Naming a constant you expect to become a variable is worth doing at the
  moment you notice, even when nothing can test it yet.**

  ⚠ **The generalizable question: what else in this tree is a one-member set?** `REGISTERED_BINDINGS`
  was `(ecs,)`; `SUPPORTED_CONTENT_HASH_FORMATS`, the key types, the suites and the protocol
  versions are all small. Every reader that *defaults* instead of threading is a defect waiting
  for the second member, and it will present as *"the counterpart's correct value is wrong"*.

  ⭐ **And the unprotected binding is worth building for what it MEASURES, not for what it
  serves.** `plain` and `ecs` differ in exactly three methods, so a session that completes over
  `plain` is a session none of whose properties were resting on the channel. This round that
  cashed out immediately: F159's session-proof site is unreachable over `ecs` (the channel keeps
  a path attacker out of `included`) and one planted signature over `plain` ends the handshake
  at **both** ends. **Build the unprotected binding before trusting the object-level
  protections, not after.**

- ⭐⭐⭐ **A LAYER THAT REFUSES ITS CALLER INSTEAD OF DOING ITS OWN JOB IS A DEFECT WITH A
  DOCSTRING DEFENDING IT — AND THE BOUND IT CITED WAS REAL.**
  *2026-10-14, `SessionStream.write` and the `ecs` `len16` bound. Enforcement point:
  `tests/unit/test_session_transport_layer_s.py::test_a_frame_larger_than_the_largest_data_body_spans_messages`,
  which drives a frame over twice the largest `DATA` body through a socket pair and reads it
  back byte for byte.*
  Layer S put each `write()` call's bytes in **one** `DATA` message and let the binding raise
  when the result exceeded `len16` (65,535). The comment said: *"one `write` is one `DATA`
  message, and that is a choice with a bound attached: a caller handing over more than the
  binding's largest body would otherwise be split silently, and a split frame is
  indistinguishable from a sender that lost interest halfway. The binding refuses it
  instead."*
  **Every clause of that is true except the conclusion.** §4.0 answers the worry it raises — a
  direction that ends with no `CLOSE` was **truncated** — and the arithmetic makes splitting
  mandatory, not optional: a `DATA` body is *"bytes of the §1.6 frame stream"*, frames run to
  ~4 GiB on a 4-byte prefix, and `ecs` carries 65,518 bytes per message.
  ⛔ **Cost: the first response over the bound — a chunked `local/files` write at 66,285
  bytes — raised inside the handler task and killed the session. 494 of 1,717 cohort checks
  failed, ~450 of them cascades reading *"use of closed network connection"* on checks that
  never ran.** Found on the first run of the gate against the session, and invisible to 5,454
  local tests because **nothing local asks this peer for a response that large**.
  ⭐ **The shape to recognise: a bound belonging to the layer BELOW, enforced by refusing the
  layer ABOVE.** The binding's largest `DATA` body is the binding's business; the frame stream
  is the core's. When a layer's limit appears as an exception in its caller's path, the
  question is not *"is the limit right"* — it was — but *"whose job is the arithmetic"*. It is
  now a declared number (`largest_data_body`) that layer S reads and splits to, which is also
  what the channel proposal's §3 declaration list asks for.
  ⚠ **And the same reasoning was wrong a second way**: a frame that spans messages means
  message boundaries and frame boundaries do not line up, which is the entire reason §4.0 has a
  *"`CLOSE` not on a frame boundary is malformed"* rule. The rule we had already built from
  that sentence was evidence against the policy, in the same file.


- ⭐⭐⭐ **PINNING A TYPE'S HASH FORMAT IN ITS CONSTRUCTOR FUNCTION PINS ONE ROUTE. THE PIN
  BELONGS IN THE ENTITY, OR THE OTHER ROUTES HASH UNDER THE PROCESS DEFAULT AND NOBODY
  NOTICES UNTIL THE DEFAULT IS NOT THE FLOOR.**
  *2026-10-09, §4.5a item 1a. **This was the SHA-384 gate's red, and go called it without
  reading our tree.** Enforcement point: `Entity.__post_init__` pins `system/peer` to
  `ALG_ECFV1_SHA256`, with
  `tests/unit/test_v7_77_identity_floor.py::test_every_construction_path_for_a_system_peer_is_pinned`.*
  §4.5a 1a pins a `system/peer`'s content hash to ECFv1-SHA-256 **unconditionally** — the one
  exception to §1.2's home-format rule. `create_peer_entity` pinned it and **every other route
  did not**: `Entity(type="system/peer", …)` and `Entity.from_dict({...})` leave
  `hash_algorithm` as `None`, which resolves to the **process-global default**. On a SHA-384
  home that is a 49-byte hash for an entity the spec fixes at 33.
  Those routes are not exotic. They are how an identity arrives from an envelope's `included`
  and gets **keyed in the index a carried peer revocation is looked up in**, and how a
  withdrawal's `{signer}` path segment is computed. The measured symptoms were exactly those
  two: **three carried peer revocations not enforced, four withdrawal records naming a
  different hash for the constituent.**
  ⭐ **We had a test file for this exact rule and it guarded one route.** It read item 4's
  warning — *"two derivation functions"* — as being about a second **function**. It is also
  about a second **route**. **A pin tested through its own constructor tests the constructor.**
  ⚠ **And the pin must not be in `compute_hash`.** §1.8 trusts a received entity's hash
  verbatim; a pin that recomputed would break byte fidelity against every sibling. Constructor
  for what we author, untouched for what we receive — there is a row for each.
  ⛔ **Arch proposed a RULE for this at revision 8 (which format a local party index uses) and
  withdrew it at revision 9 as its own error** (F-1), because landed §4.5a 1a already decided
  it and the rule *"would have made the very miss it was written to close."* **The rule was
  never the problem; our code path was.** When a spec gap and a local defect have the same
  symptom, search the landed text for the subject before proposing text.


- ⭐⭐ **AND `cbor2` ALSO *ACCEPTS* BYTES THAT ARE NOT WELL-FORMED, SO IT IS AN ORACLE IN
  NEITHER DIRECTION.**
  *2026-10-05, post-`0.8.3.24` X-9 / C-18. Enforcement point:
  `conformance.strict.wellformedness_violation`, called first in
  `protocol.framing.admit_decoded_frame`; rows in
  `tests/integration/test_wellformedness_and_correlation_x9.py`.*
  The entry below records the superset half (P-6: `cbor2` refuses invalid UTF-8, which is a
  canonical-form member) and the remedy — re-adjudicate the decoder's verdict with the walker.
  **This is the subset half, and it was worth a `401`.** `cbor2` decodes a break (`0xff`) in a
  value position to a ``break_marker`` **sentinel object** instead of raising, so go's C-18
  frame was *admitted*, dispatched, and refused `401 authentication_failed` — an authentication
  verdict about bytes RFC 8949 §3 says are not CBOR. §4.11 arm (a1) and the walker both had the
  break right; **neither ran**, because the module's design sentence was *"the walker is
  deliberately silent on well-formedness so `cbor2` stays the single authority."*
  **The corrected partition, which is the durable part:** `cbor2` is the authority for bytes it
  **rejects** (re-adjudicated by `canonical_ecf_violation`), and the walker is the authority for
  bytes it **accepts**. Neither alone is the partition. The same arm also closes trailing bytes
  after a complete item, which `cbor2.loads` silently ignores and an older comment in this file's
  subject left *"to the decoder and the length prefix"* — measured, neither refuses it.
  ⚠ **Generalizes past CBOR:** a parser library's accept/reject boundary is its own, and is
  never the specification's. Any rule of the form *"if the library parsed it, it is well-formed"*
  is an assumption about a dependency wearing the costume of a protocol statement.

- **A STATUS-BLIND REFUSAL ON A REFUSAL PATH: THE SECOND WALKER IS THE ONE NOBODY BOUNDS.**
  *2026-10-05, answering `entity-core-rust`'s `ROUTING-2026-10-05-a` §4. Enforcement point:
  `tests/integration/test_ecf_members_and_depth_bound_0_8_3_24.py::TestTheRefusalPathIsBehindTheBoundToo`,
  a source-order gate naming every receive-path walker at all three ingresses.*
  rust had a **pre-authentication process abort**: its bounded walker refused a deep frame
  correctly, and an **unbounded** second walker — reached from that refusal's own error path, to
  recover a `request_id` for §4.11 — overflowed the stack on 50 000 nested array heads, one byte
  per level. *The unbounded walker sat downstream of the bounded walker's error path, which is
  the one place a reader asking "is the walk bounded?" does not look.*
  ⭐ **py added exactly that shape this session and did not acquire the defect**, because
  §4.10(d)'s bound is enforced **at the boundary, before the first walk**, rather than per
  walker — so X-9's correlation reader (which runs `cbor2`'s C-recursive decoder over a frame
  that has just been refused) inherited it for free. **This is the first collection on a design
  choice banked at `0.8.3.24`**: *"at or before EVERY walk is satisfied by running first, and
  that is the only way to satisfy it that survives the next walk being added."* A per-walk bound
  would have had to be argued for again here, by someone adding a refusal-path reader, which is
  not when anyone is thinking about stack depth.

- ⭐⭐ **A VARIABLE-WIDTH ENCODING AGREES WITH A FIXED-WIDTH ONE UNTIL THE FIRST VALUE ABOVE
  `0x7F`, AND THEN IT IS A CROSS-PEER AUTHORITY SPLIT.**
  *2026-10-05, post-`0.8.3.24`. Enforcement point:
  `crypto.identity.encode_peer_id_varint` / `_read_peer_id_varint`, with
  `tests/unit/test_peer_id_varint_7_4.py` pinning the encoder against the conformance emitter
  over all 256 codes.*
  §7.4 is `Base58(varint(key_type) ‖ varint(hash_type) ‖ digest)`. This peer wrote
  `bytes([key_type, hash_type])` and read `data[0], data[1]`. **Every code the ecosystem
  actually uses is below `0x80`, where the two framings are byte-identical** — Ed25519 `0x01`,
  Ed448 `0x02`, every reserved code through `0x0A`, both allocated `hash_type`s — so the defect
  was unreachable for the whole life of the repo. §1.5 allocates exactly one code above it,
  `0xFE`, and go's `C-15` sends one: it decoded here with a **33-byte digest** where §1.5
  declares 32, `is_canonical_peer_id` was false, `scope_readable` was false, and **the entire
  received grant was void — `403` where go and rust answer `200`.** One signed grant, two
  authority verdicts.
  ⭐ **AND THE CONFORMANCE EMITTER HAD IT RIGHT THE WHOLE TIME.** `conformance/emit.py`'s
  `_multicodec_varint` has encoded §7.3's format codes as LEB128 since it was written, and
  `_emit_peer_id` uses it. **One repo, two derivations of one encoding, and the one that
  drifted is the one no cohort probe drives**: vectors are compared as bytes by whoever consumes
  them, the peer's decoder is reachable only over the wire, and nothing had ever compared the
  two to each other. That comparison is now a test and it is three lines.
  **Bit a second time, 2026-12-09, at the READER** (a two-byte peer-id reader under an invented
  `uint8` bound; `06fbdeb`). Now a check: `tests/unit/test_one_varint_derivation.py` keeps 7-bit
  group arithmetic in the codec and the emitter only, and the peer-id encoder is `encode_leb128`.
  **The general rule: wherever this repo encodes a wire value twice — once to emit a vector and
  once to speak the protocol — pin the two against each other over the whole input domain.**
  The emitter is written from the spec text and the peer is written from the surrounding code,
  so they fail in different directions and the disagreement is free to find.
  ⚠ **The second witness was in the fixture library and said so in a number.**
  `tests/peer_ids.py` asserted *"a canonical `0xFE` peer-id is 47 characters"*. It is 48. A
  fixture helper carrying a measured constant is a test of the encoder nobody reads as one.

- ⭐⭐ **`cbor2` REFUSES A SUPERSET OF "NOT WELL-FORMED", AND THE OVERFLOW IS A
  `non_canonical_ecf` MEMBER.**
  *2026-10-05, `0.8.3.24` P-6. Enforcement point:
  `protocol.framing.classify_undecodable_frame`, driven by
  `tests/integration/test_ecf_members_and_depth_bound_0_8_3_24.py`.*
  §4.7 partitions the input by **RFC 8949 §3 well-formedness**: not well-formed →
  `invalid_request`; well-formed and not ECF → `non_canonical_ecf`. **Invalid UTF-8 is a §5.3.2
  *validity* failure, not a §3 well-formedness one** — every head and length is correct — but a
  strict decoder raises on it, so the frame arrived at the boundary as *"does not decode"* and
  took arm (a1). That was go's `merge_p6_invalid_utf8_refused` red here and at rust's.
  ⛔ **So the decoder's verdict has to be RE-ADJUDICATED by the walker.** Walker says
  non-canonical → `non_canonical_ecf`; walker silent → the decoder was right.
  ⚠ **And the walker could not be consulted even though it existed**, because its only caller
  took an already-**decoded** frame: *a validator positioned after the decode cannot correct the
  decode.* Fifth instance of *"the rule was not un-implemented, it was unreached"* in
  `framing.py` alone. **When a rule looks implemented, check what it is DOWNSTREAM of.**
  Two more classification fixes from the same line: a **two-byte simple value below 32** is
  MALFORMED (§4.7 names it as one of the three well-formedness members) where we said
  *"re-encode"* about bytes no decoder may accept; and the **non-canonical f16 NaN**, which this
  module's own docstring had claimed and no code checked — f32/f64 NaNs were caught incidentally
  by minimization, so only the f16 spelling slipped through.

- ⭐ **A REFUSAL THE CALLER CANNOT RECEIVE IS A DROP, AND FOR A MERELY NON-CANONICAL FRAME THE
  `request_id` IS IN THE BYTES.**
  *2026-10-05, `0.8.3.24`. Enforcement point:
  `framing._best_effort_correlation_id` + `test_the_refusal_IS_CORRELATED_so_the_caller_can_receive_it`.*
  `.23` already paid for this once — a correct refusal the caller experienced as a
  `TimeoutError`. The new P-6 member arrives on a frame that is **well-formed**, so the id is
  recoverable: `cbor2`'s C decoder ignores `str_errors`, but `cbor2._decoder.loads(payload,
  str_errors="replace")` honours it. ⚠ **The lenient decode admits NOTHING** — its result never
  becomes an `Envelope`, is never hashed and never reaches a handler; the caller has already
  decided to refuse. **A lenient parse used only to address a refusal is not a lenient
  boundary**, and the distinction is worth stating because it looks like one at a glance.

- ⛔ **A DEPTH BOUND MUST RUN BEFORE THE *FIRST* WALK, NOT PER WALK.**
  *2026-10-05, `0.8.3.24` P-7 / §4.10(d). Enforcement point:
  `framing.enforce_receive_depth_bound`, with a SOURCE-ORDER assertion in
  `TestTheGateRunsBeforeEveryWalk`.*
  §4.10(d) requires a finite declared bound *"at or before every walk of the received bytes"*.
  This peer had **none**, and `.23`'s iterative rewrite of one walker is not a substitute: a
  received frame is walked at least four times here (`cbor2`'s decoder — **which recurses in
  C** — `canonical_ecf_violation`, `contains_cbor_tag`, `_attach_raw_entity_data`), and a
  per-walk bound has to be re-argued every time a walk is added. One gate ahead of all of them
  is a property of the **boundary**.
  ⚠ **The ordering needs a SOURCE assertion, because no behavioural test can see it.** A frame
  within the bound behaves identically either way and a frame past it is refused either way —
  until the walk that runs first is the one that overflows a C stack. An ordering regression
  here is a **segfault, not a failed assertion.**
  ⚠ **Assert §4.11 arm (3a)'s own observable** — *"a following request on the same peer
  succeeds"*. That is what distinguishes a bound from a crash: from outside, *"refused
  correctly"* and *"died quietly"* differ only in whether the next request works.
  ⭐ **And the hostile fixture cannot go through our own encoder.** `cbor2.dumps` raises
  `RecursionError` building a 20 000-deep value; the attacker writes `b"\x81" * 20000`. **A
  fixture built through our encoder cannot express the input the rule is about** — write the
  bytes.

- ⛔ **MOVING A VALIDATOR ONTO THE RECEIVE PATH MADE IT A REMOTE DoS — a recursive walk over
  caller-controlled nesting.** *2026-10-02, `0.8.3.23` / ECF 1.10.*
  `conformance/strict.py` is a complete six-arm canonical-ECF validator and had exactly one
  caller for its whole life: the conformance **emitter**, reading fixtures off disk. `.23` makes
  a non-canonical encoding **anywhere in a frame** a `400 non_canonical_ecf`, so the validator
  moved to the raw frame bytes at the receive boundary — where **the sender picks the nesting
  depth**.
  Measured: a 20 000-deep nest is **~20 KB on the wire** and raises `RecursionError`, which is
  not one of the walker's exception types — so it propagates out of `admit_decoded_frame`,
  **past the §4.11 refusal path**, and kills the connection with no coded frame. A remote DoS
  introduced *by the fix for a different remote DoS* (the `.19` byte-fidelity crash).
  ⚠ **`utils/ecf.py::_attach_raw_entity_data` already carried the lesson in a comment** — *"a
  frame's nesting depth is caller-controlled, so recursion here is a stack-overflow surface a
  remote peer picks the depth of"* — and it did not transfer, because the hazard is a property
  of **the input's provenance**, not of the module. **When a helper changes callers, re-ask every
  question its old caller answered for it.** A fixture reader and a wire reader are different
  threat models wearing the same signature.
  **Enforcement point:** `tests/integration/test_whole_frame_canonical_ecf_0_8_3_23.py::TestTheWalkerIsNotItselfADoS`
  — in-process depth plus a deep frame over the wire that must get a **coded** answer, and the
  peer must still answer afterwards.

- ⭐ **A RECEIVE-PATH VALIDATOR MUST NEVER REFUSE ITS OWN ENCODER'S OUTPUT, and here the
  two are one import apart.** *2026-10-02.*
  py's ECF emit deliberately uses cbor2's **pure-Python** encoder because the **C extension
  violates RFC 8949 Rule 4** at |x| ≥ 2**15. Measured for `32768.0`: ours emits `f9 7800`
  (2-byte half), the C extension emits `fa 47000000` (4-byte single) — and the new
  receive-boundary check **refuses the C extension's output**. So a future "performance fix"
  swapping the encoder back would make this peer **refuse its own frames**, presenting as an
  interop failure against whichever counterpart sent the shape first.
  `entity-core-go` named this as the one guard to add (`ROUTING-2026-10-02-d` §2: *"it can never
  reject a frame our own encoder produced"*).
  ⭐ **This also closes out `AGENTS.md`'s "native anti-pattern candidate" line:** the cbor2
  float16 Rule-4 gap is real, it is the C extension's, py does not use it for emit, and there is
  now a fixture **on** the divergent value rather than near it.
  **Enforcement point:** `TestOurOwnFramesAreAdmissible` — hand-picked shapes **and** every
  declared type entity, because one float inside one type definition is enough.

- **MALFORMED AND NON-CANONICAL ARE DIFFERENT ANSWERS, so a byte validator on the hot path
  needs two exception types.** *2026-10-02.*
  §4.11 partitions the input: bytes that do **not** decode are `400 invalid_request` (arm a1);
  bytes that **do** decode and are not canonical are `400 non_canonical_ecf`. A single
  all-or-nothing `is_canonical_ecf(data) -> bool` cannot serve the receive boundary, because its
  `False` covers truncation as well as a tag — and answering *"re-encode without the tag"* about
  bytes that are actually cut short sends an honest caller to the wrong layer.
  `canonical_ecf_violation()` reports **canonical-form members only** and is deliberately silent
  on well-formedness, keeping `cbor2` the single authority (it has already accepted the payload
  by then). `is_canonical_ecf` keeps the old contract for the emitter, which asks a different
  question.
  ⚠ The ORDER also matters and is a ruling in both directions: the canonical check runs
  **before** the non-map arm, so a non-canonical non-envelope names its encoding rather than its
  shape. Reversed, every member reads `invalid_request` — DR-3's own defect from the far side.
  **Enforcement point:** `TestTheA1PartitionStillHolds`.

- **A CODED REFUSAL THE CALLER CANNOT CORRELATE IS A DROP WEARING A FRAME.** *2026-10-02.*
  `_send_decode_refusal` set `request_id = ""` for every `FramingError` — correct while they all
  meant *the bytes did not parse*, because a truncated frame has no readable id. `.23` adds a
  member whose frame **decoded**, so §5.2a's *"correlated by `request_id` where the id is
  available"* is satisfied and dropping it is not.
  Measured: the caller got a **`TimeoutError`**, not a `400`, while the peer logged
  `unmatched EXECUTE_RESPONSE request_id=''`. §4.11's *"a drop blocks the caller to its own
  §6.11(c) deadline"* reached **through a coded frame that really was sent**.
  The seam now reads `getattr(exc, "request_id", None)` so *"does this cause know its id"*
  belongs to each exception class rather than to a list maintained at the seam; one
  `_correlation_id` derivation serves both refusal paths.
  ⚠ **A status-only check set cannot see this** — a vector asserting *"non-canonical frame →
  400 non_canonical_ecf"* passes either way if the prober reads the socket rather than
  correlating. Routed to conformance as a check-set row.

- **§1.8's "store the original bytes" is a DECODER requirement here, and in a language where
  the decoder hands back a native value it is the only place it can live.** *Candidate,
  2026-10-01 — one defect, 842 cascaded FAILs on the cohort gate, found by `entity-core-go`'s
  first fully-armed run of this peer.* `cbor2` decodes a non-canonically-encoded value to the
  same native object a canonical encoder would produce: `{"v": 1}` written with the `1` as
  `0x18 0x01` decodes to `{"v": 1}`, and re-encoding it yields `0xA1 0x61 0x76 0x01` — different
  bytes, different content hash. So *validate-on-receipt* computed **our** digest of **their**
  value and answered `400 hash_mismatch` to a conformant sender, and §5.2a's coded refusal
  **closes the connection**, so one legitimate request ended the session for everything after it.
  A remote DoS reachable by any peer holding an ordinary grant.
  **go and rust do not have to decide this.** Both decode an entity's `data` into a raw byte
  slice and keep it, so "the original bytes" is a language event they get for free. py is the
  seat where it has to be carried deliberately — and that asymmetry is a finding about the
  spec's implementability, not a local inconvenience: §1.8 states three clauses (validate then
  trust · store the original bytes · forward as-is, MUST NOT re-serialize) and all three are
  one clause in a typed language and three separate mechanisms here.
  **The shape of the fix is the transferable part:** a `dict`/`list` **subclass** (`RawDict` /
  `RawList`) carrying `raw_cbor`, created by `ecf_decode` and honoured by `ecf_encode`.
  Because the wrapper *is* a dict, no handler, index, matcher or test changed — and because
  hashing goes through the encoder, receipt validation and forward-as-is both became the
  sender's bytes with no second entity model. **Keyed on the SHAPE (`type` + `data` siblings),
  never on a list of positions**: the frame's root and `included` are entity-shaped, and so is a
  `source_envelope` nested in a `params` field, which is the ingress a census of decoder call
  sites structurally cannot see (`DR-5`).
  **Residual, stated rather than hidden:** a `data` value that is a bare **scalar** keeps no
  provenance — you cannot attach an attribute to an `int`, and the id-keyed range table is
  ambiguous for interned values. Closing it needs a side channel on `Entity` and a wire-dict
  key, i.e. the invasive design the subclass avoided. Pinned by
  `test_ecf_raw_byte_fidelity_1_8.py::test_a_scalar_data_value_is_left_alone` and routed to the
  cohort as a question about vector coverage, because the same input shape is the same DoS.
  Enforcement point: `tests/unit/test_ecf_raw_byte_fidelity_1_8.py` (16 rows, both controls) and
  `tests/integration/test_merge_byte_fidelity_and_nul_path_1_8.py` (the cohort vector end to end
  over a socket).

- **"A detail block is not run order" — and a diagnosis that lands only in `STATUS.md` has to
  be re-derived, by the same seat, on the same two checks.** ***RATIFIED*** — *second instance,
  2026-10-01, the first being 2026-09-16.* A routed report named the failing check as
  `extract_malformed_path_total` ("a remote DoS on a NUL-byte path"), and both times the NUL path
  was **already correctly refused `400`**: the connection had been killed 18 checks earlier by
  `merge_noncanonical_byte_fidelity`. A `write: broken pipe` is reported against the request that
  **discovered** the dead socket, not the one that closed it — so in any cascade the detail block
  names a bystander, and the `RUN`/`FAIL` sequence is the only thing that names the cause.
  **The 2026-09-16 session got this exactly right and wrote it in `docs/STATUS.md`**, where it
  was true, specific, and invisible to the session that needed it — the next run of the same
  gate re-derived the whole thing from the log. *A diagnosis is durable only where its subject
  lives.* That is why this one is a test file whose docstring carries the finding, not a
  paragraph in a status entry.
  **The check:** before accepting any cross-impl report that names a failing check, `grep -n`
  the check name in the log and read the **first** FAIL in its category, plus the message of the
  one after it (`connection reset` / `EOF` / `blocked: depends on` are cascade markers, not
  findings). Enforcement point: `tests/integration/
  test_merge_byte_fidelity_and_nul_path_1_8.py` — both arms in one file, with the NUL arm
  asserting the connection *survives*, so the bystander can never again be mistaken for the
  cause here.

- **A detector must name the class YOUR codec mints, and the public name is the wrong one.**
  *Candidate, 2026-09-16 — found by a discipline row, not by the wire rows.* `cbor2.CBORTag`
  **is** `_cbor2.CBORTag`, the C extension's class. `ecf_decode` deliberately goes through the
  **pure-Python** decoder (the C extension's tag dispatch cannot be intercepted), which mints
  `cbor2._types.CBORTag` — *a distinct class*. The first draft of `_CBOR_TAG_TYPES` read
  `(cbor2.CBORTag, _cext_types.CBORTag)`: **one class named twice**, blind on exactly the path
  it guards and correct-looking everywhere else.
  **What caught it is the entry.** Every wire row failed *identically to an unfixed peer*, so
  the behavioural evidence pointed at the check being absent rather than blind — and the
  diagnosis went to the wrong place. The row that separated them was the **two-derivations**
  row (byte-walker vs object-walker), written as a two-representations discipline and not
  expected to fail. *When a fix's rows fail exactly as the unfixed tree did, suspect the
  fix is present and blind before suspecting it is missing.*
  **The check:** when a guard tests `isinstance` against a library type, assert **structurally**
  that the class your own decoder returns is in the tuple — `type(decode(encode(x)))` — because
  no behavioural row can tell *"the detector is blind"* from *"the detector is absent"*.
  Enforcement point:
  `test_tag_policy_preadmission_5a.py::TestTheTwoDerivationsAgree::
  test_the_detector_names_the_class_OUR_DECODER_MINTS`. This is `_register_cext_type_adapters`'s
  own documented hazard, arriving from the decode side one function away from the comment
  describing it.

- **A STDLIB exception shared by two causes with opposite obligations is a ruling you did
  not make — and the discriminator is usually already on the object, unread.** *Candidate,
  2026-09-15 — fourth construct of the "a wire value with no call site to review it" law,
  after the `=` default, the status-named constructor and the `getattr` fallback.*
  `asyncio.readexactly` raises `IncompleteReadError` for **a peer hanging up cleanly between
  frames** and for **a frame whose declared payload never arrived**. §4.11 gives those
  opposite answers — silence is correct for the first (no frame was ever offered) and
  `400 invalid_request` is owed for the second. py caught the exception **one arm above** the
  refusal path and logged `reason=incomplete_read (peer hung up cleanly)` for both, so every
  truncated frame got a bare close.
  **What makes this construct worse than the other three.** You own a default argument and
  you own a constructor, so the fix is where the bug is. You do **not** own
  `IncompleteReadError`, so there is no place to attach the distinction and nothing to grep
  for — and the handler reads as correct, because *"the peer hung up"* is a true description
  of one of its two causes. The discriminator was already present and free: **`e.partial`** —
  empty means nothing was consumed at a frame boundary, non-empty means a frame was begun.
  One attribute, never read.
  **The check:** for every `except <StdlibError>` on a protocol boundary, enumerate the
  **causes** that raise it, not the situations you had in mind — and if two causes owe
  different answers, re-raise as your own type at the point where you still know which one
  it was. Doing it at the raise site is what makes the disposition a property of the frame
  rather than a guess at the catch site. Enforcement point: `FrameTruncatedError` /
  `PayloadTooLargeError` carrying `(status, code, stream_synchronized)`, plus
  `test_a_clean_EOF_AT_A_FRAME_BOUNDARY_is_still_silent` — the control a fix to the
  truncated arm breaks, which is how you learn you have started answering ordinary
  disconnects.

- **A matcher inside a hash-determining function is wire contract — and the obvious tool in
  your language is the trap.** *2026-08-18, implementing the SA-PY-8 ruling.*
  `EXTENSION-REVISION` §2.4 filters versioned bindings through `glob_match`, names it, and
  never defines it. The filter decides trie membership and **the trie root is the version's
  identity**, so the matcher is part of the hash. The fork is language-shaped: Go's
  `path.Match` `*` does **not** cross `/`; Python's `fnmatch` `*` **does**. Reaching for the
  obvious tool in each language yields two filters, two roots for identical content, and **no
  error at the call site** — two DAGs that will not converge and nothing that looks wrong.
  **The check:** when a helper feeds a value that gets hashed, its semantics are wire, not
  style — write it out and pin it, don't call a stdlib whose rules you did not read. Filed as
  SA-PY-11, because picking a sibling's implementation as the spec is what we are otherwise
  not allowed to do. Enforcement point: `tests/unit/test_revision_exclude_glob.py`, which
  keeps `fnmatch` as an explicit **control row** so the wrong tool fails loudly later.
  ***RULED 2026-08-18*** *(arch's ruling §1) — and the interim fix we shipped
  was wrong in three separate ways, which is the part that generalizes.*
  §2.4 is now **four closed forms** — `*` · `<literal>/*` (§5.4 subtree, crosses `/`) ·
  `*<literal>` (byte suffix) · `<literal>` exact — plus §4.4.17 **V6**, which *rejects*
  anything else at config write. Three corrections to carry:
  - **A correct finding does not make its proposed remedy correct.** The report was upheld and
    produced the ruling; the fix we proposed (doublestar) was retracted cohort-wide a packet
    later. We had measured against Go's `path.Match` as the reference — *which has no `**` at
    all*, so it was never a valid control. **State the finding and the remedy as separate
    claims, and check the remedy's control as hard as the finding's.**
  - **"Match the sibling exactly" is a defensible interim and an indefensible reference.** Our
    port faithfully inherited both `path.Match`'s segment scoping (wrong — form 2 crosses `/`)
    and a `**` the corpus never reserved. Copying an unruled matcher copies its unruled parts.
  - **Rejecting beats defining when the surface is hash-determining.** A spec that *omits* a
    token and one that *rejects* it are indistinguishable until a config carries one, and
    "each impl does something reasonable" is exactly how two stdlibs got in. Write-time
    rejection is the mechanism: an unrepresentable config cannot be stored, so no two
    conformant peers can hold patterns they read differently. **When you pin a grammar, ask
    what refuses the patterns outside it** — a matcher with no validator is half a pin.
  **And landing it found the second matcher, which is the older law with a new subject.**
  `auto_version.py` carried its own exclude matcher for §6.1's emission gate, where `/*` was
  *segment-scoped* — so `tmp/*` suppressed the version for `tmp/x` and not for `tmp/a/b`,
  while the trie filter kept both out. One peer disagreeing with itself, and the divergent
  half was the one no test drove past depth 1. **A concept with two implementations in one
  process is the two-representations bug; the second one is usually the "intentionally
  narrow" helper written before the rule existed.** Same pass: `_exclude_covers` accepted
  `system/revision/` as covering a subtree, which under form 4 excludes one path and nothing
  beneath it — V2 would have passed a config whose reentrancy exclusion does not exclude.
  **A validator built on the old matcher is wrong the moment the matcher is ruled; grep every
  caller, not just the one the ruling names.** Third instance, one surface over, filed as
  SA-PY-12: the merge-config path matcher was `fnmatch`, non-conformant under both candidate
  readings of §2.3.
  ***SA-PY-12 RULED 2026-08-18 in our favour*** *(arch `86d6b20`, REVISION 3.12)* — merge-config
  `pattern` **is** the four forms, decided by §5.1's own worked example (*"all `.lock` files use
  `source-wins`"* is form 3, the one form §5.4 cannot express). Two things to carry:
  - **A matcher moved to a new field without its validator is half a pin, and we shipped that
    for a day.** SA-PY-12's fix put merge-config on `_glob_match` while V6 still bound
    `exclude`/`exclude_types` only, so an unevaluable pattern was **storable** and then fell
    silently to form 4 — the accept-then-mismatch shape V6 exists to prevent, one field from
    where V6 was put. §4.4.18 **V7** closes it (`7e56047`). *When a matcher gains a call site,
    the rejection rule gains it in the same commit.*
  - **How arch made the scoping error, recorded because the method is one we use.** The "and
    nowhere else" clause was scoped by a **census of `*`-bearing patterns**, and
    `glob_match(config.data.pattern, …)` carries no `*` — so *the field that most needed
    scoping was structurally invisible to the measurement that set the scope.* **When a rule is
    scoped by an inventory, the inventory's unit must be the thing the rule binds.** That is the
    gate lesson in this file's fourth two-representations entry, arriving from the spec side.
  - **A filing can produce a larger finding than the one filed.** Verifying our report, core-go
    found `pattern_specificity` called by §5.1 and defined **nowhere** in the corpus — all three
    seats had invented one, ours byte-identical to go's, rust's counting the `*`. The surface
    decides which config wins, hence the merged bytes, hence the version root. Landed here as a
    four-key total order (`7e56047`). **Route the ambiguity even when you have a working local
    answer; the value is in what the other seats find while checking it.**

- **A default argument is a wire decision with no call site to review it.** ***RATIFIED
  2026-09-02*** *— the `entity-core/7.0` law (a constant we chose, on a wire surface, that no
  local test can see) in a third shape, with an **error code** as the constant and a **default
  parameter** as its hiding place. Found by walking §3.3's code SET after core-go walked the
  §4.7 row set.* `ExecuteResponse.bad_request(..., code: str = "bad_request")` and
  `ConnectError(..., code: str = "bad_request")`. **`bad_request` is in no spec code set** —
  §3.3's 400 row declares *"Default `code` = `invalid_request`"* (landed at the 0.8.2.2 PD-1
  fold) and 0.8.2.4 adds *"MUST NOT mint a synonym"*; the string appears in the corpus once, at
  §5.1's M3 rule, as the thing you must **not** surface. Twelve kernel sites inherited it.
  **The mechanism, and it is the whole entry.** The *same peer* emits the correct
  `invalid_params` from ~80 handler-tier sites and the synonym from 12 kernel sites — and the
  difference is not care, it is that the handler sites **state** their code and the kernel sites
  **inherit** one. A default is invisible to exactly the review that reads call sites: every
  call site is correct-looking, because the wrong value is not written at any of them. Same
  family as *"a binary operator with no arm for the absent case is a policy decision wearing a
  type guard"*, one construct over — there the ruling hid in an `if`, here in an `=`.
  **Three things made it survive a suite that names it.** (1) Six test files *mention*
  `bad_request`; **none asserted our emission of it** — our constant on both sides, the version
  string's exact configuration. (2) The §4.7 table file's own docstring states the default
  accurately, **one session earlier**, while fixing the rows a probe named: *a probe family
  names rows, and nobody was assigned the default.* (3) It is a **code**, not a status, so every
  refusal still refused — nothing observable was ever wrong for a caller who did not read the
  code, which is every caller in our own tests.
  **The checks, in the order they are cheap:**
  1. **Grep your defaults for wire values.** Any `= "…"` in a constructor signature that reaches
     `result.data.code`, a type name, a format byte, or a protocol string is a spec value with
     no reviewer. Pin it against the **spec's declared literal**, never against what you emit.
  2. **When a sibling's report makes you re-read a spec section, read the paragraphs around the
     rows, not just the rows.** The sentence that produced this finding sits directly under the
     §4.7 table and is about the *code set*, not about any row — so a reader who arrives via a
     row-numbered relay scrolls past it. The row-walk rule (*walk every row when N are reported*)
     has a set-walk sibling: **walk the enumeration the rows draw from.**
  Enforcement point: `tests/integration/test_generic_400_code_is_invalid_request.py` — the wire
  pair for a codeless refusal, a spread row that fails a peer which special-cases one raise,
  both constructor defaults pinned against §3.3's text, and an **AST ratchet at zero** on the
  literal. *The gate corrected its author on its first run* (the standing "a gate's first act
  should be able to correct its author" shape, fourth instance): it found `peer.py`'s
  `getattr(e, "code", "bad_request")` — a fallback on an exception that always carries a code,
  invisible to the read that fixed the constructor — and one site that is **not** ours to fix,
  `EXTENSION-SIGNALING` §9.2's closed enum, which pins `bad_request` for the same class core
  §4.7 forbids a synonym for. Filed as SA-PY-33 rather than changed: core-go carries the
  identical string at the matching site, so it is the corpus disagreeing with itself.
  **And one place the value must NOT become the right code:** `connect_refusal` reports what the
  **remote** said, so filling an absent code with the plausible generic would fabricate a claim
  about a peer that made none. It carries `""`. *A default is a decision; the correct decision
  is not always the correct value.*
  **Second construct, next day (2026-09-02, CE-1), and it generalizes the rule past `=`.** The
  pre-establishment refusal answered **`403 capability_denied`** where §4.2/§5.2a pin `401
  authentication_failed`, at both of its call sites, and neither site named a status or a code:
  both read `ExecuteResponse.forbidden(request_id, message)`, a **named constructor that
  hardcodes the whole pair**. So the general form is not *"grep your default arguments"* — it is
  **any construct that supplies a wire value the call site does not write**: a default argument,
  a status-named constructor, a `getattr` fallback. All three have now bitten in eight days, and
  all three are invisible to the same review, because reviewing call sites is how you find wrong
  values and none of these has a wrong value *at a call site*.
  **Two things this shape adds that the `=` shape could not.** (1) The wrong value was **a real
  code from a real table** — `capability_denied` is §5.2a's authz default — so nothing looked
  minted, which is the cover `bad_request` never had. A code is only right *relative to an
  input*, and a helper named for a status cannot know the input. (2) It carried the **status**
  too, and the status is what encodes §5.2a's auth/authz class, so the same construct that hid a
  code hid a *classification*. **When a helper is named for a status (`forbidden`,
  `not_found`, `conflict`), every caller has silently agreed with its class** — grep those
  helpers' call sites and ask, at each, which spec sentence assigns that class.
  Enforcement point: `test_pre_establishment_execute_ce1.py::TestBothBoundariesShareOneRefusal`
  — but note what it pins, because it is the opposite of the ratchet above: the fix is a
  **shared** refusal (`_pre_establishment_refusal`) reached from both boundaries, i.e. one more
  construct supplying a value no call site writes. That is deliberate and it is the trade: a
  value stated in one place is reviewable, a value stated in zero places is not. What makes the
  difference is that the helper is named for the **input** rather than for the status, and that
  the structural row asserts both gates reach it.

- **A field with no consumer *anywhere in the cohort* is not a converged field — it is an
  unmeasured one, and the first seat to implement it creates the divergence rather than
  finding it.** ***RATIFIED 2026-09-01*** *— the validator-vs-consumer law (§2.4 `exclude`, the
  `peers` dimension, the resolver ceiling) with the missing consumer in **all three trees at
  once**, which is the shape none of those instances could warn about. Cost: py could not dial a
  go peer, measured, and the tree was `4138 P` green on both sides of the break.*
  `entity-core-go` implemented V7 §4.7 row 1 (§4.5's `protocols` *"Intersection, must be
  non-empty"*) and relayed it as *"both siblings owe the `handleHello` intersection check."*
  True, complete as a description of the work, and **applying it verbatim would have partitioned
  the cohort**: this peer advertised **`entity-core/7.0`** while §8.4, go and rust all say
  **`entity-core/1.0`**. Measured against a live go peer at `7262f17`, before touching anything:
  `400 incompatible_protocol · initiator=[entity-core/7.0] responder=[entity-core/1.0]`.
  **The mechanism, and it is the reusable half.** Every previous instance of this law had a field
  with a producer and no *local* consumer, so a cross-impl run could catch it — someone else read
  the field. Here **nobody** read it, in any tree, for the life of the project. Three peers
  carried it on every hello and agreed perfectly on the *behaviour* (ignore it) while disagreeing
  on the *value*. **A dead field cannot diverge observably**, so the 358-vector corpus, the 1616
  wire checks and three green suites were all evidence about a field none of them could see.
  The divergence was *created* by the first conformant implementation.
  **Why the direction of the check hides it, and this is what to carry past this bug.** Row 1 is
  a **responder** obligation, and a peer that implements it against the wrong constant still
  passes every responder-side check anyone will ever write — ours and the cohort's — because a
  probe dialing *you* offers *your* string back to you. **A negotiated value is only testable
  from the seat that does not choose it.** So the row that found this had to dial **out**, and
  the general form is: for any field whose value your peer *asserts*, the discriminating test is
  one where the other end asserts it instead.
  **Two things this does NOT license.** It is not an argument against go's relay — their
  measurement, their site and their fix were all correct for their peer, and the relay could not
  have contained a fact neither seat had. And it is not "check the constant" — it is *find the
  field's consumer in the cohort, and if there is none, the field's value has never been tested
  by anything.*
  **And it repeats the versioning conflation this file already refuses, one layer down.** The
  `7` was read off the specification's **title** (`ENTITY-CORE-PROTOCOL-V7`, cited as v7.69
  throughout) while §8.4 pins the wire identifier two thousand lines away. The top of this file
  spends a section on *"our release version is not the protocol version"*; the same mistake
  reached the wire because **a document's version and the identifier it pins are two numbers,
  and one of them is a string a peer compares byte for byte.** Filed as SA-PY-32 asking for the
  one cross-reference that would have prevented it: §4.5's row names §8.4's literal.
  Enforcement points: `test_connect_protocols_intersection_4_5.py` —
  `TestTheVersionStringItself::test_the_advertised_version_is_the_one_8_4_pins` (pinned to what
  **§8.4 declares**, not to what we emit, per the `PINNED_ROOT_HASH` lesson), the **AST-based**
  zero-ratchet against a second literal, and the `system/peer/info`-vs-hello row that compares the
  two surfaces a peer states its version on — they were separate literals, so each surface's suite
  asserted its own and neither could see the other. Seven mutations, seven correct predictions;
  the one that matters is that reverting the constant to `entity-core/7.0` turns **only** the
  version row red — every behavioural row passes, because both sides of a local test use the same
  constant. *That is the entry, restated as a measurement.*
  **Corollary, earned in the same pass: a rejection probe malformed in a second dimension is a
  harness defect that only surfaces when someone implements the rule it violates.** Landing the
  intersection turned go's `format_agility.agility_unknown_1` red — its hello encodes key_type
  `0xFD` *and* advertises `entity-core/v7`, a **third** spelling in no spec and no tree. This is
  the D11 rule (*"when two rules gate one write, every rejection test must satisfy the rule it is
  not about"*) with a **sibling's probe** as the subject. The right response was **not** to
  reorder our checks to suit it: tracing it (A1) found that §4.5 names hello *"the canonical
  earliest reject point for an unsupported `key_type`"* and we rejected only at `authenticate` —
  a real gap that `AGILITY-UNKNOWN-1` tolerated because it is satisfied *"at any handshake
  surface"*. **A vector written to accept any of several surfaces cannot tell you that you are on
  the wrong one**, so the gap read green until an earlier check took the surface away. Fix the
  spec's rule, not the probe's expectation — and keep the probe's own malformed frame as a test
  row, because the tidy frame your fixtures would have written cannot discriminate the ordering.

- **A new wire field has THREE homes and only two of them have a test that fails when you miss
  one.** *Candidate, 2026-09-01, building RELAY v1.3 — the two-representations law with the
  **declared type** as the representation nobody enumerated.* Adding `forward-request.
  expires_at` and `limits.max_retention_ms` touched the constructor (`make_*`), the handler
  that reads them, and `types/definitions.py`. The first two are exercised by every behavioural
  row you write *because you are writing them to test the behaviour*; the third is a separate
  file nothing in the feature's own test set imports. So the field shipped, worked, was
  mutation-verified — and was **undeclared**.
  **The only thing that saw it was a sibling's type census**, reporting `field "expires_at":
  optional locally, missing remotely`. Open-type-tolerable, hence a WARN rather than a FAIL, and
  still a real defect: a peer type-checking against our published `system/type` rejects a
  request *we ourselves send*. A WARN in a 446-row category is also the least-read line in the
  run.
  **The check:** after adding a wire field, grep `types/definitions.py` for it before you
  commit. And build the gate against the **constructors**, not against a field list — a
  hand-maintained list is the artifact that goes stale, and the constructor already knows every
  key it can emit. Enforcement point:
  `test_relay_store_bounds_v13.py::TestTheDeclaredTypesCarryTheNewFields`, which asserts
  `set(make_forward_request(...).data) - set(declared_fields)` is empty, so the *next* field is
  caught here rather than by whoever reads our types next. Mutation-verified.
  *And the mutation cost the work twice: it was run against an **uncommitted** type edit, so the
  `git checkout --` restore took the fix out with the mutation. The "mutate a committed file"
  rule below, hit in exactly the shape it describes — it is a rule about the restore step, and
  the restore step is the one you run on autopilot.*

- ⭐⭐ **THE LIBRARY'S ANSWER IS NOT THE PROTOCOL'S, AND `S + L` NEEDS NO KEY AT ALL.**
  *2026-10-29, core §7.3 under post-`0.8.3.30` C item 7, F175. Enforcement point:
  `entity_core.crypto.strict`, in front of every `verify_signature` /
  `verify_ed448_signature`; `tests/conformance/test_ed25519_strict_vectors.py` (the anchor's
  eleven) and `tests/unit/test_strict_verification.py` (the half that cannot skip).*
  OpenSSL — and so `cryptography` — implements ref10's checks, which test that the **top three
  bits of `S` are clear** rather than `S < L`. `L` sits just above `2**252`, so `S + L` for
  every `S` a signer produces clears those bits and **verifies**. Read a genuine signature off
  the wire, add a constant, and this peer accepted it as the signer's. No key is involved. The
  conformance anchor measured **five of six** Ed25519 libraries lenient by default.
  ⚠ **The set is EXACT IN BOTH DIRECTIONS**, and over-building it is the easy mistake: a
  **mixed-order `A`** whose cofactorless equation holds is **accepted** — there is no
  prime-order subgroup test, because only the holder of `A`'s key can make such a signature.
  Cofactored (ZIP-215) verification is a *different* rule that accepts points this one refuses.
  ⭐ **Why delegating the equation is sound, written down because it is the part a reader will
  doubt:** ref10 recomputes `R' = [S]B − [k]A` and compares its **encoding** with the `R`
  received — that is cofactorless; comparing encodings equals comparing points **once `R` is
  known canonical**, which the pre-checks establish; and the library performs no subgroup test,
  which the rule requires it not to. So pre-checks plus OpenSSL is the ruled set and not a
  superset. All eleven anchor vectors agreed on the first run, both *accept* rows included.
  ⚠ **State the small-order test as `[cofactor]P == identity`, not as a blocklist of
  encodings** — a blocklist is a list that can be short by one and reads as complete.
