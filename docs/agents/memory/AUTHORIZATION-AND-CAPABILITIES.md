# Authorization, capabilities and scope matching

**When to open this:** Open this before touching `capability/`, a grant dimension, a scope matcher, or any handler's permission check.

V7 §5.2's four dimensions, §6.3's path check, scope canonicalization, resource targets, and the delegation paths. Most entries here are live security findings that a green suite did not see.

> These entries were moved verbatim out of `AGENTS.md`. Each is a finding with a
> mechanism and, where one exists, a named enforcement point. An entry that could
> become a check should become one — and then it leaves this file.

---

- ⛔ **A WRITE NOBODY ASKED FOR IS STILL THE CALLER'S WRITE. A DISPLAY A COMMIT MOVES IS CHECKED BEFORE THE FIRST WRITE,
  AND ONE DENIAL REFUSES THE COMMIT WHOLE.**
  *2026-12-19. Enforcement point: `tests/unit/test_revision_perfile_rows.py::TestCommitWhoseCallerMayNotPutTheRecord`
  (red against the skip: `(200, None)` for `(403, capability_denied)`).*
  py's `commit` minted the version, moved the head, then bound the live `.conflicts/` records path by path, skipping
  any the caller could not `put`, on the reasoning *"a record left decides nothing"* (per-file §11.2's first bullet).
  That is true of the **state** and says nothing about **authority**: the records are a caller-capability row
  (§11.2 `commit (records)`), and `EXTENSION-REVISION` §9.5's caller-authorized writes say *"If any path is denied,
  the entire operation MUST fail — no partial writes"*. rust read it so, arch adopted rust's denial arm as a wire row
  (arch `-19-a` A-19a-2). The fix computes the steps first (`_pf_record_steps`), checks each, then writes. A
  harmlessness argument about what a skipped write leaves is not a licence to skip it.

- ⚠ **MOVING A HOUSEKEEPING WRITE UNDER THE OWN-CODE JUDGE TURNS A REFUSAL INTO A RAISE. A SWEEP THAT RIDES SOMEONE
  ELSE'S REQUEST MUST CATCH IT, OR A NARROW GRANT FAILS THAT REQUEST.**
  *2026-12-13 (b). Enforcement point: `tests/integration/test_continuation_join_completion.py::TestSweepAll::
  test_the_sweep_is_judged_as_continuations_own_code[False]`.*
  binding-admits §23.6 put CONTINUATION's join sweep under CONTINUATION's grant. `OwnCodePathway` raises
  `OwnCodeWriteDeniedError` on a write the grant does not cover, and the sweep runs inline in an `advance` of a
  **different** join, so the first narrow-grant row answered that unrelated advance with an exception. The sweep now
  logs the refusal and leaves the swept join as it was. **The grant is `*` today, so nothing in production refuses
  yet**: the row is what makes the planned narrowing (B-515) a declaration and not an outage. Marker collection already
  swallowed per-marker failures, so it needed nothing. The same applies to any hook converted next.

- ⛔ **UNDER CONTENT ADDRESSING, A PROPERTY KEYED ON A HASH IS HELD BY ANYONE WHO CAN REPRODUCE THE BYTES. KEEP
  PROVENANCE ON THE IN-FLIGHT OBJECT, NEVER ON ONE THE STORE HOLDS.**
  *2026-12-09, COMPUTE road-and-memo R1. Enforcement point: CX-13 and CX-14 in
  `tests/integration/test_compute_a_closures_authority_follows_its_road.py`, and `road_on_a_copy` in `compute.py`.*
  Compute kept a set of authorized closure hashes, so a tree-read closure byte-identical to one the evaluation built
  ran with the caller's authority. The fix keys the road by object identity. **Two traps in the fix:** the store hands
  back the same object for a hash, so marking it marks every later read (mark a copy); and two refusals that differ
  only in prose (*not held* / *not admitted*) leak the bit the code was unified to hide. Before keying any check on a
  hash, ask whether a caller can make the bytes.

- ⚠ **WHEN A RULE ADDS A TERM TO A MINTED TOKEN, THE RULE THAT HANDS BACK A HELD TOKEN MUST COMPARE IT TOO.**
  *Candidate, second instance 2026-12-09 (core `-N`; the first was revision 10's lifetime guard). Enforcement point:
  the reuse-compares-the-carry row in `tests/integration/test_n_caveat_mint_rows.py`, and `delegation_caveats` as a
  required, undefaulted argument of `_handshake_token_is_reusable`.* A changed carry takes effect only when the held
  token ages out otherwise. A third instance makes this a discipline: list every reuse path when a mint gains a term.
  And `-N`'s own lesson: a caveat that binds the chain walk and not a mint the peer signs at the holder's request
  protects a form, not the grantor's decision. When a caveat is added, list every road by which authority leaves the
  holder.

- ⛔ **A GRANT SELECTOR THAT RE-IMPLEMENTS `check_permission`'S LOOP DROPS A DIMENSION, AND EACH FIX FINDS ONE MORE.
  WHEN A RULE SAYS "THE ENTRY DISPATCH MATCHED", ENUMERATE EVERY TEST OF THE LOOP AND ASSERT EACH ONE.**
  *2026-12-07, core `-G` G4. Enforcement point:
  `tests/unit/test_core_g_g4_a_handler_applies_the_entry_dispatch_matched.py::test_g4_the_entry_must_cover_the_requests_resource`.*
  `find_matching_grant` was fixed for `peers` and the undeclared-key skip (G1, `6eb8ca2`), and was still not the
  loop: it never ran `resources`, so a request on a path only the second grant covers was handed the first grant's
  `allowances`. Two passes over one function, one dimension each. **And the build stage missed two more sites, which
  an independent review found:** `substitute.chain._find_consult_grants` unioned every matching entry and selected by
  a constraint (`d009846`, now `find_matching_grant`), and compute read `allowances`/`constraints` off the TOKEN's
  top level, where no token carries them, so every `system/compute` limit was dropped (`6614deb`;
  `test_core_g_g4_compute_applies_the_entry_dispatch_matched.py`). For a rule about "a handler that applies a grant's
  X", **grep every handler for `"allowances"` and `"constraints"`** rather than starting from the one site the packet
  names. That grep could become a gate, and it is not one yet.

- ⛔ **A FIELD MEANS WHAT ITS TYPE SAYS. A VERIFIER THAT READS `data` WITHOUT `type` ACCEPTS EVERY STATEMENT THE KEY
  EVER SIGNED.** *2026-12-07, core `-H` H1 (keystone F336). Enforcement point:
  `tests/unit/test_core_h_a_capability_is_a_token_at_every_link.py`.* `verify_capability_chain`,
  `minted_under_is_live` and `verify_handler_grant` all read a capability's fields and never its `type`; a
  `primitive/any` carrying a token's fields and its granter's signature verified as a delegation at the leaf and as a
  parent. When adding a reader of a signed entity's fields, test the type first.

- ⛔ **ONE SPEC CONTRADICTION CAN BE BUILT BOTH WAYS AT ONE SEAT, ONE READING PER SITE. WHEN A RULE SAYS "A STORED
  ENTRY CARRYING X", FIND EVERY READER OF X AND MAKE THEM READ THE SAME FACTS.**
  *2026-12-07, go `-07-b` R-07b-5, SA-PY-150. Enforcement point:
  `tests/unit/test_s15_mints_are_bounded_by_the_caller.py::test_both_minted_under_readers_agree_on_a_dropped_root_record`
  (red with the record read put back at dispatch).*
  §5.1 says a `minted_under` entry does not read its root's issuance record; §6.7 item 5 says the provenance check
  does. py had built **both**: `Peer._get_handler_grant` read the record (from `-41-C` F9, cited to §6.7) and
  `record_lifetime.policy_entry_is_live` did not (from `-K`, cited to §5.1). Each site was right about the sentence
  it cited, each had its own tests, and no wire input could tell them apart, because py never drops a live root's
  record. go asked *"which reading did you build"* and the honest answer was *"both"*. **A question about one field
  is a grep for every reader of that field**, not a look at the reader you remember. The fix was §5.1's reading at
  both sites, on arch `-07-a` §6.

- ⚠ **THE SESSION SLOT IS A REUSE INDEX, NOT A RECORD OF WHAT WAS DELIVERED. NAME TOKENS FROM THE ISSUANCE RECORDS.**
  *2026-12-06, revised 2026-12-07 for core `-F`. Enforcement point:
  `tests/integration/test_b1_one_live_handshake_token.py::TestB1aOverTheWire` and `tests/unit/test_issuance.py`.*
  `read_minted_capability` returns `None` once the session record's `expires_at` passes, and that `expires_at` is
  whichever token was written **last**. Built on it, E1's `renew` step 3 read *"delivered none"* for the token it
  existed to replace, and B1's revoke missed a live token behind an expired one. Both are gone with `-F`: E1 was
  withdrawn, and a mint revokes nothing. The lesson outlived its instances: **"what may I hand back?" (the slot,
  gated on expiry) and "what is outstanding?" (`issued_roots_for`, over the records) are different questions**, and
  the slot never answered the second. Under `-F` an identity holds many live tokens and the slot names one.

- ⛔ **A REFUSAL FOLDED INTO A WEAKER ONE IS INVISIBLE UNTIL AN INPUT FAILS BOTH. ORDER-ONLY DEFECTS NEED DOUBLE-FAILURE ROWS.**
  *2026-12-06, core `-E` E6 and `0.8.4.3` `-C` row 21. Enforcement point: `tests/unit/test_e6_validity_order.py`
  (`future+empty`, `future+expired` red on the old code) and `tests/unit/test_chain_step_codes_c4_c21.py`.*
  Two at once, and go had both: the `created_at > F + S` test ran **after** `temporal_validity`'s interval verdict,
  so a future-dated link with an empty interval answered `capability_expired`; and an unverifiable key type at the
  author or a link granter fell through to *"no signature verifies"* (`401`/`403`) instead of `400
  unsupported_key_type`. Every single-defect input answered right in both cases. The `authenticate` step-order fix
  (`3 → 0 → 3 → 1 → 2`) was the same shape. **When a rule names an order, write a row for each adjacent pair that
  fails both tests at once — that is the only input that tells one order from another.**

- ⛔ **A PER-MEMBER REFUSAL INSIDE A LOOP THAT EXITS EARLY ANSWERS BY LIST ORDER. TEST EVERY MEMBER BEFORE YOU COUNT.**
  *2026-11-30, `-41-B` G4-a (h), `99e0b1f`. Enforcement point:
  `tests/unit/test_g4a_h_every_listed_signer_is_tested.py` (signer first and last; `last` red on the old code).*
  `verify_capability_chain`'s K-of-N arm ran `_address_refusal` per signer **inside** the counting loop, which
  `break`s at the threshold. An unrun-format signer listed first was `400`; listed last, the threshold was already
  met and the same root was admitted. go had the identical defect. Our own G4 commit (`19b2bb8`) claimed the signer
  arm and shipped no row for it, so nothing here could see the order. **Any refusal about a member of a list that
  is scanned with `break`/early-return gets a row with the bad member first AND last.**

- ⛔ **"CONFIRM X IS COMPLETE" IS ANSWERED FROM THE CODE, ONE NAMED FACT AT A TIME, NEVER FROM OUR OWN PACKET.**
  *2026-11-30, `-41-C` F9 (P-30l-2), `432fcd3`. Enforcement point:
  `tests/unit/test_s15_mints_are_bounded_by_the_caller.py::test_f9_*` (expired ancestor, dropped root record).*
  Arch ruled *"F9 is complete at py if…"* from our `-30-a` §4, which said only signature re-verification was missing.
  Walking the four facts F9 names against `_get_handler_grant`: revocation and held were read across the chain, but
  the interval of the `minted_under` link **only**, and the root's issuance record **never**. Our description of
  the gap was wrong, and a ruling was built on it. **When a ruling enumerates what a check reads, map each item to
  a line of ours before replying, and say which line.**

- ⚠ **WHEN A NEW READ JOINS A CHECK, FIXTURES THAT HAND-MINT "OUR" TOKEN BREAK — RECORD ITS ISSUANCE, DON'T WEAKEN
  THE CHECK.**
  *2026-11-30, F9. Enforcement point: the `_record_issued` helper in the three S-15/rev15/SA-PY-92 test files.*
  Four rows built a caller token with `store.put` alone, which a real mint never does (-K writes the record). Adding
  the root-record read reddened them correctly.

- ⚠ **WHEN A RULE NARROWS WHAT A RECEIVER READS, OUR OWN SENDERS OF THAT OPERATION BREAK FIRST. GREP THEM BEFORE
  READING THE RED AS FIXTURES.**
  *2026-11-30, `-41-B` G7 (a request's chain is what it carries). Enforcement point:
  `tests/integration/test_sdk_subscription.py::…test_an_unresolvable_deliver_token_is_refused_by_the_peer` (its
  held-but-not-carried arm) and the network lifecycle rows.*
  Taking the store arm out of `subscribe` reddened 24 rows. Most were not fixtures: the SDK's `subscription.subscribe`
  sent a deliver-token **hash** and documented *"the token must already be resolvable by the peer"*, and the network
  extension's self-subscribe did the same in-process. Both now carry the token, its chain and signatures
  (`carried=`, `execute_with_capability(included=…)`). **A receiver-side narrowing is also a sender-side obligation;
  find every sender in this tree before you call the failures stale fixtures.**


- ⛔ **A CREDENTIAL HANDED OVER AS BARE `data` IS JUDGED AS A GRANT OF OURS. A RECIPIENT'S TOKEN MUST BE *PRESENTED*,
  AND "AN EMPTY CEILING CONFINES NOTHING" WAS TRUE ON ONE ARM ONLY.**
  *2026-11-26, A-25q-2, `05203a5`. Enforcement point:
  `tests/integration/test_result_delivery_spends_the_deliver_token.py` (three rows over sockets; the admitted one is
  red with either half of the fix reverted).*
  `deliver_async` presented the request's `deliver_token` into a **local** inbox and, for a remote one, passed its
  `data` as the dispatch authority. PD-2 then read the token as this peer's own grant: a §3.6a token names no `peers`,
  Dimension 4's absent default is the local peer, and py refused its own result delivery to the peer that minted the
  token. Presenting it fixed Dimension 4 and failed Dimensions 1-2 instead, because `_dispatch_presenting`'s remote
  arm re-entered the gate with `ceiling or {}`, and an empty grant authorizes nothing. The docstring said an empty
  ceiling *"confines nothing"*. That held on the local arm, and the remote arm had never been driven.
  ⚠ **When a function has a local and a remote arm, a property its docstring states is a claim about both. Drive both.**


- ⛔ **A REFUSAL STRICTER THAN THE RULE CAN HIDE THE RULE'S HOLE: CHECK WHICH PATHS IT RUNS ON, NOT JUST WHAT IT REFUSES.**
  *2026-11-25, arch A-25o-2. Enforcement point:
  `tests/integration/test_continuation_stored_authority_t8.py::TestAThirdPartysTokenIsNeverArmed` (five arms, each red
  with `_refuse_third_party_dispatch_capability` removed).*
  py refused any `dispatch_capability` not granted to this host, reading CONTINUATION §4.2 (iii) as binding a local
  target. It looked like the strongest posture in the cohort, and the go row's third-party arm would have read it as
  correct. **It ran only inside the T8 static verify**, which skips a `target_extract` arm and a remote target, and it
  admitted a leaf granted to this host by a delegate of the armer. So the third-party hole was open on three shapes
  while the strict check refused the one shape the ruling admits (the armer's own token). The rule is one check at
  install, ahead of every target branch: grantee is the armer, or grantee is this peer **and** granter is the armer.
  ⚠ **When a security check sits inside a branch, list the branches it does not run on** before calling the property
  held.

- ⭐⭐ **A RULE THAT FIRES ON "A FRESH MINT" TURNS EVERY MINT SITE THAT SKIPS THE REUSE RULE INTO A REVOCATION OF A LIVE
  HOLDER. -P DID NOT BREAK RENEW. IT MADE RENEW'S MISSING REUSE STEP VISIBLE.**
  *2026-11-24, `8343f65`. Enforcement point:
  `tests/integration/test_p_a_replaced_handshake_token_is_revoked.py::TestTheDialedEnd::test_a_renewal_under_unchanged_policy_revokes_nothing`
  and `tests/integration/test_s6_connect_renew.py::test_renew_returns_the_current_usable_grant`; both go red with
  reuse forced off.*
  py had three handshake mint sites (authenticate, the §6.5 (b) dialer, `connect:renew`). Two ran
  `_reusable_handshake_token` and renew did not: its docstring read K-8's *"after `revoke` alone, renew returns a
  **new** token"* as *"never a reuse"*, although the reuse rule already refuses a revoked token. Before -P that was
  harmless, a spare live token. After -P every renewal from unchanged policy revoked the token the holder was using,
  and every delegation rooted at it. Validator pass 7b caught it
  (`xsubd_an_owner_rooted_token_delivers_under_default_grants`: the deliver token is a leaf of the admin's
  connection grant). The local suite stayed green because our own renew rows had been changed to adopt the renewal,
  which hid the problem from the one row that would have seen it. go has one `issueConnectionGrant` behind
  authenticate and renew, so it cannot diverge this way. **When a rule keys on the output of a step, list every
  site that produces that output and check that each one runs the same step before it** (here, the reuse rule).
  Changing a test to adopt the new behaviour is a sign to look for this, not a fix.

- ⭐⭐ **A DISPATCH A PEER MAKES *FOR* A PRINCIPAL RAN UNDER A GRANT OF THE PEER'S OWN, AND EVERY FIXTURE THAT "PROVED"
  DELIVERY DELIVERED THROUGH THAT HOLE.**
  *2026-11-24, deliver-token DRAFT 2, arch's ruling of SA-PY-142. Enforcement points:
  `tests/integration/test_deliver_token_draft2_arrival.py` (Amendment 1 rows 1–3, the operation half, revocation at
  arrival, the async local inbox; each red with `presenting=None`), `test_subscription_handler.py` (rebuilt on signed
  tokens), and `tests/subscription_harness.py::kept_deliver_token`.*
  `subscribe` judged the deliver token's own scopes, in this peer's frame, and the delivery then ran through
  `extension_execute` under `create_full_access_grant()` **with the operation the subscriber chose**. Remote deliveries
  rode the connection grant, so the token was stored and **never sent anywhere**. A remote subscriber with a token rooted
  at itself wrote into any local inbox, or drove `data/…` with `put`. **33 rows went red when the hole closed, and none
  of them was a regression**: empty-grant tokens (`{"grants": []}`), unsigned fake-hash tokens, a NETWORK token whose
  signature was stored but never bound. Each had been asserting the shortcut.
  ⚠ **When a fix makes a fixture fail, ask what the fixture was relying on before you repair it.** A token that no key
  signed cannot pass a provenance check, and a fixture built from one was never evidence about authorization.
  ⚠ **The arrival check is `verify_standing_capability` plus scope on the token, not a second verifier**
  (`Peer._dispatch_presenting`), with the deliverer's grant only as the ceiling. Remote and local take one path.

- ⭐ **A WRITE THAT ANSWERS A HASH IS A READ. GATING THE READS AND NOT THE WRITES THAT ECHO WHAT THEY READ LEAVES THE
  READ OPEN BY ANOTHER NAME.**
  *2026-11-22, go `-22-c` §1 (G-22c-1). Enforcement point:
  `tests/unit/test_revision_a67_admission.py::TestAHistoryIsReadableOnlyUnderGetOfItsPrefix::test_create_is_not_read_gated_and_discloses_no_head_to_a_non_reader`,
  red before `3f1f034`.*
  §15.3 gated `branch`/`tag` `list` and `status`, and left `create` ungated on G-22a-2's premise that it *"returns no
  hash"*. It returned `version: <head>` on the no-source arm, so a caller refused the head by `list` learned it from
  `create`. **Our own comment beside the gate stated the false premise**, and so did go's decision at its seat. Rust
  found it by reading the response, not the rule. Two seats taking one premise on trust is still one check, not two.
  ⚠ **When a read gate lands, grep every operation's result for the value the gate protects**, not only the
  operations the rule names. The named-source arm could not leak: a non-reader resolves no name, and a hash it
  supplied is its own.

- ⭐⭐ **-K TURNS EVERY HAND-SIGNED LOCAL ROOT IN THE SUITE INTO A REFUSAL, AND THE REFUSAL IS RIGHT.
  RECORD IT IN THE FIXTURE, NEVER BY RELAXING THE CHECK.**
  *2026-11-17, -K. Enforcement points: `tests/integration/test_k_issuance_records.py` (the §8 rows, mutation-checked
  red with the check off), its `TestRootTrustIsRelaxedAtOneSiteOnly` (the only `holds_issuance_record=None` in
  `packages/` is the -I presented arm), and the keyword itself, which has no default.*
  Wiring the record check reddened **58 rows**, every one a fixture that signs a root with the peer's own key and
  presents it to that peer: `tests/continuation_caps.put_signed_cap`, T8's `_cap`, item 5's `_signed_cap`,
  `tests/signed_capability.local_signed_capability` and compute's F4 fixture. That is go's R2. The fixture stands in
  for the operation that mints, so it writes the record (go's `recordLocalRoots`).
  ⛔ **The tempting fix is a default of `None`** so the 40 direct callers of the chain walk keep compiling. That makes the
  next production caller skip -K by not knowing it exists. They pass `holds_issuance_record=None` explicitly instead,
  and the gate keeps `None` out of `packages/`.
  ⚠ **A record holds its root** (§6.2 *held* is "bound at a path"), so a continuation's removal no longer releases a
  root this peer issued. Cut B's release row was narrowed to say so; routed as P-K-1.

- ⭐⭐ **A NARROWING STRICTER THAN THE TEXT HIDES TWO THINGS: THE DEFECT IT CAUSES, AND THE HOLE THE
  TEXT HAS. WIDEN TO THE TEXT ONLY WITH THE WIDENED SET ENUMERATED, ONE KIND AT A TIME.**
  *2026-11-10, cut H. Enforcement point: `tests/integration/test_identity_r82_cut_h.py::TestARetirementAuthorizesNothing`,
  red with `KIND_RETIREMENT` in `_AUTHORIZING_KINDS`.*
  `_identity_find_authorizing` took `identity-cert` only, where §3.6 defines the step as the default minus ended
  certs. The narrowing looked safe, because it refuses more. ⛔ **It was a defect:** a handoff's or a recovery's key had
  no road, so an agent cert k2 signed after a handoff could not verify at all. That is the same defect as ROLE's walk
  (`SA-PY-125`, H-4), one layer down in the verifier, and go's packets never named it because go builds the default.
  ⛔⛔ **Widening to the text exposed the opposite hole.** The default also returns a **retirement**, whose `attesting`
  is the quorum, so the walk terminates at it and a retired key keeps authorizing (`SA-PY-126`). A narrowing that
  is stricter than the text is never evidence that the text is right. Ask what each kind the text admits would do
  as a link, and keep the ones that confer something (`identity_confers_function`).

- ⭐⭐ **A PREDICATE THAT REFUSES ON AN ENDED TARGET CANNOT ENUMERATE WHAT THAT ENDING ENDS — AND
  ONE CALLED FROM INSIDE `admissible` CANNOT CALL `admissible`.**
  *Candidate, 2026-11-10 (T8, cut G, repair set §7.11 rule 2 amended and §7.12). Enforcement
  points: `tests/integration/test_identity_r81_cut_g.py`
  `TestR81RecoveryAfterAHandoff` (the descendant cascade) and
  `test_recovery_of_the_handoff_is_applied_at_the_agent` (the certified check), and the
  mutation that removed the certified walk's handoff step, which only that row killed.*
  identity's `admissible` for a handoff runs `lifecycle_applies`, and that refuses a handoff
  **whose target is already ended**. That is correct for counting, and wrong for the cascade
  that has to *find* what a recovery of C ended: run after the recovery is in place,
  `admissible` no longer sees any handoff descending from C, so the cascade finds no keys and
  k2 keeps its cap. The certified check (`_handle_belongs_to_quorum`) has the opposite
  problem. It is called **from** `lifecycle_applies`, so routing its handoff walk through
  `admissible` loops (handoff → its target's recovery → the anchor → this check → the
  handoff), and this module has no recursion guard to stop it. **Both readers use
  `_handoff_verifies`**: shape, item 55's `attesting == target.attested`, and the dual
  signature, which is a verification and not a verdict about what has happened since.
  ⚠ The general shape: *when a reader runs after an event, or inside the predicate it would
  call, ask whether that predicate's answer already reflects the event.* Verification
  ("is this statement signed by who it says") is safe to ask at any point. A verdict ("does
  this reader still apply it") is not.


- ⭐⭐ **A REACH CHECK THAT REUSES `check_caller_permission` READS THE EXECUTING HANDLER'S
  SERVE BOUND — SO IT ANSWERS "MAY THIS HANDLER SERVE IT", NOT "WOULD `get` SERVE IT".**
  *Candidate, 2026-11-07 (T8, X-2). Enforcement point:
  `tests/unit/test_x2_keep_answers_only_what_the_caller_could_read.py`
  `test_the_bound_is_system_trees_not_the_executing_handlers`.*
  DRAFT 2 makes a remote `keep`'s reach check *exactly* `get P`'s `check_caller_path`, serve
  bound included — and the bound is **`system/tree`'s**, the handler that owns `get`.
  `HandlerContext.check_caller_permission(op, path, handler_pattern=…)` lets you name the
  handler frame and still uses `self.serve_bound`, the **signature** handler's. At a peer
  whose tree bound is narrower than the signature handler's grant, that answers `200` where
  `get` says `403`. **Use `HandlerContext.caller_may_get(path)`**, which asks the dispatcher
  for the owner's bound through `serve_bound_for` and refuses when it cannot be read. ⚠ The
  general shape: *a ceiling travels with the handler that owns the operation being imitated,
  not with the handler doing the imitating.* The next extension that answers "could the
  caller have read this?" needs the same method, not a second one.


- ⭐⭐ **A CHAIN'S ROOT IS NOT AN AUTHORITY, AND IT TOOK THREE SEPARATE FINDINGS IN ONE ROUND
  TO STOP BEING ONE HERE.**
  *2026-11-04, companion items 55, 56 and 57. Enforcement points:
  `lifecycle_applies`, `identity_is_authorized_revoker`, and the rows in
  `tests/integration/test_companion_draft15_identity.py::test_the_root_grinding_control` and
  `test_companion_draft16_identity.py::TestARevocationIsJudgedByTheReadersAnchor`.*
  *"Only the quorum at the root of `target_cert`'s chain may do X"* is a rule three different
  pieces of this module implemented, and it is **unsound for a reason that is one sentence
  long**: a top-level `identity-cert` is K-of-N by its quorum and the key it certifies does
  **not** sign it (§3.6), so **any quorum can certify any key** — and the chain walk is
  existential (item 16), so the root is whichever chain the walk happens to find. **The root
  is a claim anyone can add to.**
  ⛔ The three instances: a recovery or retirement answered to its own `attesting` with nothing
  tying `target_cert` to it (item 55, which reached the identity's **own agents** and revoked a
  local peer→controller cap); `identity_is_authorized_revoker` walked the chain and took
  `chain[-1].attesting`, so grinding a cert's content hash below the genuine one made the
  attacker the revoker of everything beneath it (item 56); and a recovered cert stayed live, so
  the lowest-hash tie-break answered the compromised key (item 57).
  ⭐ **Arch's own first fix for item 55 WAS the root rule**, and its second adversarial review
  broke it. The conformance anchor's cold read then found the third instance. *When a rule is
  withdrawn, grep for every site that implements the withdrawn form* — the replacement is
  `_anchor_for_handle`, and the thing to search for is not the item number but the construct:
  `walk_attesting_chain(...)[-1]`.
  ⚠ **The replacement is named, never walked**: one hop from the target, no fallback, because a
  chain can pass through handles whose entries name different quorums.

- ⭐⭐ **A SIDE EFFECT THAT *REMOVES* AUTHORITY MUST NEVER RUN BEFORE VERIFICATION, AND
  "WE CAN UNDO IT LATER" IS TRUE OF EXACTLY THE OTHER DIRECTION.**
  *2026-11-04, companion item 52 and go's `P-G-04c-2`. Enforcement point: phase 1 runs before
  `_apply_post_validation_side_effects` on every creating path in `identity.py`; pinned by
  `tests/integration/test_identity_v32.py::TestALocalCreateRunsPhase1AndKeepsItsBinding`.*
  `create_attestation` applied its capability side effects unconditionally, under a comment
  that is worth quoting because it is the whole defect: *"Safe pre-validation because these
  caps are local-only — if the cert later proves invalid, consumers (`:process_attestation`)
  will trigger the corresponding revocations."*
  ⛔ **That is sound for ISSUING a capability and false for REVOKING one.** An issued cap is
  withdrawn by the later refusal; a **revoked** cap has no compensating action and no consumer
  un-revokes anything. So a foreign quorum's retirement — unverified, unanchored, and in a
  request shape this handler refused one call later — permanently removed this peer's
  peer→controller capability. **go measured it from outside and we could not see it from
  inside**, because every local instrument was green.
  ⭐ **The general form, worth applying to any deferred-validation argument:** *"a consumer
  will fix it later"* is only available for effects that **grant**. Enumerate the side effects
  of a pre-validation path and ask which of them a later refusal can reverse; the ones it
  cannot are the ones that were never deferrable.

- ⭐ **AN ANCHOR THE ATTACKER CAN SEED MUST NOT OUTRANK THE READER'S OWN TRUST ROOT, AND THE
  OBVIOUS ORDER IS THE WRONG ONE.**
  *2026-11-04, companion item 58 (`F204`). Enforcement point: `_anchor_for_handle` consults
  `trusts_quorum` **first** for any handle that quorum certified; pinned by
  `test_companion_draft16_identity.py::TestTheReadersOwnQuorumDecides`.*
  Checking the cached contacts entry first and falling back to `peer-config`'s `trusts_quorum`
  reads like defence in depth and is a takeover: item 54's stated cost is that **a thief who
  holds h can seed an entry**, and recovery exists for exactly the case where h's key is
  stolen. So the entry refuses the legitimate quorum's recovery and admits the thief's — **at
  the identity's own agents.** go shipped that order; this implementation would have.
  ⚠ **The specific-to-general lookup is the trap.** *"Prefer the more specific anchor"* is a
  good instinct everywhere except where the specific one is the thing an attacker can write.
  ⛔ **And the lookup that decides this must read DEFAULT liveness**: asking *"did Q certify
  this handle?"* must not ask *"…and has that cert since been recovered?"*, or it calls the
  very predicate whose answer it is computing. Relayed by go as item 58's recursion trap, and
  the shape to remember is that **an authority question asked about a key is older than
  anything that has since happened to that key.**

- ⚠ **ITEM 57'S "NO `enumerate_live_*` WALK RETURNS IT" HAS ONE READER WHOSE POLARITY IS
  INVERTED, AND OBEYING IT THERE WEAKENS A CHECK.**
  *2026-11-04, filed as `SA-PY-109`. Enforcement point: the omission is stated in
  `_live_top_level_controllers_for_quorum`'s docstring, and the divergence is routed.*
  Every other reader of *live* in `identity.py` asks *may this confer authority*, and item 57
  removes an ended cert so it confers nothing. §9.2's operational-key confinement asks the
  opposite — the set it builds is of signers **forbidden** under `public/` — so filtering ended
  certs there **permits** a signature the peer currently refuses. We kept refusing and filed
  the reading.
  ⭐ **The general rule this earns: before applying a rule phrased as *"X is no longer
  returned as live"*, check each caller's polarity.** A rule written for readers that grant
  will, applied to a reader that forbids, quietly open the thing it was written to close.

- ⭐⭐ **A REQUIREMENT SPLIT ACROSS TWO FUNCTIONS GETS BUILT IN THE ONE THE ROW NAMES, AND THE
  OTHER HALF READS GREEN ON EVERY INSTRUMENT — INCLUDING A ROW THAT IS TELLING THE TRUTH.**
  *2026-11-04, companion item 46 (DRAFT 14 round). A live security hole. Enforcement point:
  `tests/integration/test_companion_draft14_quorum.py::TestACachedAnchorIsItsHandles`, four
  rows driving the **seeding** side, plus the `attesting` comparison in
  `entity_handlers.identity._verify_recovery_against_cached_publish`.*
  IDENTITY §9.4's compromise-recovery anchor has two halves: one function **populates**
  `contacts/{hex(handle)}/quorum-publish` and another **reads** it. The reading half was built
  here, was fail-closed on a cache miss, and was pinned by a row — last round's tracker
  recorded it as *"already conformant … pinned by a row so *already right* is a claim"*, and
  every word of that was accurate. ⛔ **The populating half, twenty lines up the same file,
  keyed its entry by the arriving publish's own `published_handle` and checked nothing else.**
  No test that the publishing quorum was the handle's, no set-once, no chain rule. So Mallory's
  quorum publishes with Alice's handle, a contact that has not yet cached Alice seeds
  **Mallory's** snapshot, and §9.4 validates Mallory's recovery rotation of Alice's handle
  against it. **The anchor that exists to stop a takeover performed one.**
  ⚠ **Why no instrument saw it.** The row covering §9.4 passes, because §9.4 is correct. The
  claim *"item 46 is conformant here"* would have been written by anyone checking the way we
  checked. A grep for the requirement's noun finds the function that reads it. **Absence of a
  check is only findable by enumerating the condition's SIDES, not its mentions.**
  ⭐ **Compare go, which had the easier version**: no seeding function at all (a TODO) and §9.4
  unbuilt, with *"two comments claiming it was validated via §9.4 fail-closed."* go's lesson is
  *a comment can say a MUST runs when nothing implements it* — findable by opening the
  function. **Ours is not findable by opening a function, because the function you would open
  is right.**
  **The rule: when a requirement states a condition over two entities or two functions —
  *"seeded only when the contact holds a cert"*, *"validated only against a publish whose
  `attesting` is the recovery's"* — write down both sides before claiming either, and drive
  each with its own row.** Arch stated this one in terms (*"the condition is checked when
  either entity arrives, in either order"*) and the *either order* clause is itself a third
  side that needed its own row.

- ⭐⭐ **`check_caller_permission` APPEARED NOWHERE IN `identity.py`, SO EVERY PATH THAT HANDLER
  DERIVES WAS BOUND WITH THE CALLER'S AUTHORITY NEVER CONSULTED.**
  *2026-11-04, companion item 45, core §6.8 row 1 (landed for rounds). Enforcement point:
  `entity_handlers._common.check_caller_path_in`, the one site all four derived writes go
  through, plus
  `tests/integration/test_companion_draft14_quorum.py::TestTheFrameOfAComposedWrite`.*
  An attestation's §5.3 tier path, a revocation's canonical path and `publish_attestation`'s
  new path each contain the hash of an entity the handler itself authors — so **no caller can
  name them and dispatch never saw them**, which is exactly row 1's case: *"derivation is not
  the discriminator."* The grep that finds this is one line and nobody had run it.
  ⚠ **The frame is the NAMESPACE OWNER'S, not the serving handler's.** IDENTITY
  `create_quorum`'s quorum entity is checked as **`system/quorum` `create`**, never as
  `system/identity` `create_quorum` — *"IDENTITY's surface is a route to QUORUM's authority,
  not a second grant of it. Otherwise a grant on an IDENTITY operation would create quorums
  that QUORUM's own grants do not reach."* go shipped the wrong frame and had it corrected;
  **having no check at all meant there was no wrong frame to correct, which is not the better
  position.**
  ⛔ **And the serve bound's absence was justified by the condition rather than by an
  exemption.** `system/identity`'s `builtin_scopes` entry read *"its attestation and revocation
  cascade write the tree directly, **under the caller's authority**; it makes no
  sub-dispatch"* — and *under the caller's authority* is precisely what row 1 governs. With no
  `max_scope` the row-1 ceiling is the empty own grant, which admits nothing, so adding the
  checks without the declaration refuses every `create_attestation`. **Third seat to hit that
  trap at a different item** (rust on 44, go on 45, here on 45 from the other side).
  **The grep that would have found it: `grep -L check_caller_permission` over every handler
  that binds a path it derives.** A handler with derived writes and no permission call is the
  shape, and *"writes under the caller's authority"* in its own documentation is the phrase
  that marks it.

- ⭐⭐ **PY HAD NO KEEPER ON THE SYNC PATH AT ALL, AND THE ROW WE REPORTED AS *ITEM 34 BUILT*
  DROVE THE CREATING-OPERATION KEEPER INSTEAD. A MERGED, CORRECTLY SIGNED `quorum-update`
  BOUND FINE AND THE QUORUM NEVER ROTATED.**
  *2026-11-03, companion items 22 / 34 / 42 (DRAFT 13 round). Enforcement point:
  `tests/integration/test_companion_draft13_quorum.py::TestAKeeperDoesNotDependOnBindOrder`,
  five rows; the keeper is `entity_handlers.attestation.keep_arriving_signatures`, called
  from `entity_handlers.tree._handle_merge` after its whole bind loop.*
  **A signature's only home is `/{signer_peer_id}/system/signature/{hex(target)}`** — another
  peer's namespace, which item 22 explicitly refuses to widen a sync surface into. `tree:merge`
  ingests `source_envelope.included` into the **content store** and binds what its snapshot
  names, so a carried signature stayed content-store-only; `signed_by_signer` reads this
  request's `included` and then **the pointer**, and the next reader carries nothing. So the
  update bound, counted for nothing, and the set did not move.
  ⛔ **The row that said otherwise is the finding.** `quorum_sync_keeper_keeps_for_the_resolved_set`
  is named for the sync path and drives `entitled_signers_for` in a **creating operation's**
  context. That is a different road. *A row named for a path it does not drive is worse than no
  row, because it answers the question nobody then asks again.* Ask what **operation** a row
  dispatches, not what it is called.
  ⭐ **The mechanism we chose is a third shape item 34 does not name, and it is the cheap one:
  bind every binding, then select.** Item 34 offers *a keeper before the bind commits* or
  *deliver out of readers' reach, keep, then bind*; neither is needed if selection runs once
  over the complete bind set. Then **item 42 (*"one write's bind order MUST NOT change what is
  kept"*) holds by construction** rather than by go's carried view or rust's
  `entitled_signers_arriving`. ⚠ **The property is "no suspension point between the loop and
  the keeper"**, so a future `await` there breaks it in silence —
  `test_the_merge_keeper_runs_with_no_suspension_point_before_it` reads the AST for exactly
  that, because *"both are in this function"* is not the claim.

- ⭐⭐ **THE KEEPER SELECTED FROM WHAT THE WRITE *CARRIED*, SO A CALLER COULD CHOOSE WHOSE
  SIGNATURES GET KEPT BY CARRYING A PREDECESSOR IT NEVER BOUND.**
  *2026-11-03, companion item 42 — arch changed item 34's wording from *carries* to **binds**
  and the new word named a live hole here. Enforcement point:
  `test_a_keeper_keeps_nothing_for_a_carried_unbound_predecessor` and
  `..._for_a_carried_unbound_quorum`; the fix is `entity_handlers.quorum._resolve_quorum_event`
  plus the single `judging_set_for_own_event`.*
  **`content_store.get(supersedes)` is not a bound-state read.** Both an EXECUTE's
  `envelope.included` and a `tree:merge`'s `source_envelope.included` land in the content
  store before anything binds, so *"is this the quorum's predecessor"* answered yes for an
  entity under **no authority at this peer** — the every-namespace write core C §2 item 3c
  rules out, reached through a field rather than through a path. Three sites had it:
  `entitled_signers_for`'s predecessor and quorum-entity reads, and `_judging_set_for`'s.
  ⚠ **Canonical paths are what make *is it bound* cheap.** `quorum_entity_path` and
  `quorum_event_path` turn the question into one tree read; without a canonical home it would
  need a reverse scan, which is the reason a seat reaches for the content store in the first
  place.
  ⭐ **The structural fix was collapsing two answers into one function.** The keeper and the
  verifier ask the same question — *which set is entitled to judge this event* — and answered
  it separately, in their own words. Every divergence between the two copies was a defect no
  row could see, because a keeper that keeps for the wrong set is a **silence**. Three were
  live at once (the carried reads, item 41's first publish, item 41's double resolution).
  *Two implementations of one predicate is two chances to be wrong and one chance to notice.*

- ⭐⭐ **BOTH OF THE CORE'S OWN RETENTIONS OUTLIVED THEIR AUTHORITY, AND ONE OF THEM WAS
  WRITTEN DOWN IN OUR OWN GATE FILE AS AN ACCEPTED STATE.**
  *2026-11-03, core C DRAFT 10 item 3c / keystone's F199. Enforcement point:
  `test_companion_draft13_quorum.py::TestACoreRetentionEndsAtItsEvent` (two behavioural rows)
  and `test_every_retention_names_the_event_that_ends_it.py::test_a_core_retention_declares_its_reliance_predicate`
  (structural, per kind). The fix is `_chain_proof.retain_while_bound` at
  `handlers._handle_register` and `capability._handle_configure`.*
  **`register` and `configure` store the caller's chain (§6.5) and item 3c counted it as
  *held*.** `unregister` released its effect; a policy entry's removal released nothing, and a
  plain `tree:put` removal of a grant released nothing either. So *"every re-configure grew
  both what the peer holds and the set of signatures `keep` accepts over it"*, indefinitely.
  ⛔ **The `capability-policy` entry in `test_every_retention_names_the_event_that_ends_it.py`
  read: *"nothing in this tree removes a policy entry, so there is no end event to attach a
  release to — the retention lasts as long as the entry, which is the peer's lifetime. Recorded
  here rather than given a release that fires on nothing."*** That reasoning is sound about the
  **operation** and wrong about the **condition**, and writing it down made it invisible: the
  file whose job is *"every retention names its end"* carried a declared exemption that another
  seat's audit then found. *A declared absence is still an absence, and declaring it does not
  make it a design.* When a gate file needs an exemption, that is the moment to route the
  question, not to record the exemption.
  ⭐ **Three of item 3c's four endings are one read-time predicate** (*"is anything bound at
  this effect's path"*): the extension's own operation, a plain removal, and a `configure` at a
  key §6.9a.1 canonicalizes. The fourth, a **replacement** that keeps the binding, is
  `Retentions.reset` after the write.
  ⚠ **And installing the predicate FORCES the keep below the write.** With it, a
  `keep_callers_chain` taken before its authority is bound finds its own link *not held*,
  `keep_signature` answers `404 target_not_held`, and the chain is stored nowhere while the
  operation reports `200`. `register`'s comment had argued the opposite order (*"so a partial
  write cannot leave a grant whose parent is unreadable"*) for a window that does not exist —
  the emits are synchronous — and `persist_chain_proof` already adds before it drops.

- ⭐ **A SHOULD-TIER TIDY-UP BECAME A SILENT REVOCATION THE MOMENT A RETENTION'S END BECAME A
  READ-TIME CONDITION.**
  *2026-11-03, core C DRAFT 10 item 3c. Enforcement point:
  `test_every_retention_names_the_event_that_ends_it.py::test_a_canonicalization_moves_a_retention_rather_than_ending_it`;
  the fix is `Retentions.rename`, called from `capability._canonicalize_policy_entry`.*
  **§6.9a.1 rewrites a Base58-keyed policy entry at the hex path and unbinds the Base58 one.**
  The retention was recorded at the Base58 path, so *"is anything bound here"* answers **no** —
  and an entry that is still there and still relies on its configurer's chain loses it. **The
  authority did not end; its address changed.**
  ⚠ **The text invites it.** Item 3c lists canonicalization among the events that *end* a
  retention; go's reading — *"canonicalization moves the retention with the entry"* — is the
  only one that keeps the authority working, and it is the one to build. Routed to arch as a
  wording ask rather than silently diverged from.
  ⛔ **`rename`, not `release` then `retain`.** `is_retained` is read at `keep` time, so a
  window in which the hash is retained by nobody answers `404 target_not_held` for a target
  that is held. *An end condition read at request time turns every bookkeeping gap into a
  reachable wrong answer.*

- ⭐⭐ **THE READER RESOLVED AND THE KEEPER DID NOT, SO A CORRECTLY SIGNED `quorum:update`
  KEPT SIGNATURES NOBODY COUNTS AND THE GROUP SILENTLY NEVER ROTATED. NO WIRE ROW AT ANY
  SEAT CAN SEE IT.**
  *2026-11-02, companion item 34 / go's **S-39** — the mirror of the defect go found at
  itself, held there by `TestQuorumSyncKeepsByTheResolvedSet`. Enforcement point:
  `tests/integration/test_companion_draft12_quorum.py::TestTheKeeperKeepsForTheResolvedSet`,
  two rows plus a `concrete`-mode control; the fix is
  `entity_handlers.quorum.resolve_member_set` called from `entitled_signers_for`.*
  **Two halves of one question disagreed about what a signer set is.** At read time
  `_verifies_over` runs `_resolve_slots` and looks for signatures by the **resolved**
  controller keys. At write time `entitled_signers_for` — which decides whose signatures a
  creating operation may keep — returned the **member references** for exactly the two kinds
  item 29 reads from an event's own fields (`quorum-publish`, `quorum-update`). So under
  `identity-resolved` the keeper kept nothing a reader would ever look for: the signature
  ended with the request, the walk found none, and *"the update is not a link"*.
  ⛔ **The symptom is a SILENCE, which is why it needed a grep rather than a row.** A `200`
  comes back, the attestation is bound, and the quorum simply does not move. Nothing refuses;
  there is no error to search for.
  ⚠ **And a green cohort gate does not rule it out, by construction.** Every passing
  `identity-resolved` check verifies an **ordinary** attestation whose `attesting` is the
  group — that path goes through `current_signer_set`, which resolves, so it is green either
  way. Only a quorum's **own event** takes item 29's read-from-fields branch, and only a
  non-`concrete` mode makes the two sets differ, because `concrete`'s resolver is the
  identity function. **Two independent conditions have to coincide, and no vector set drove
  both.** go found its own instance by reading our packet and checking the mirror; we found
  ours because go asked for one grep. *Ask the mirror question when a sibling reports a
  defect in a surface you both have.*
  ⭐ **The rule the pair earns: when a set is read from fields rather than from the
  resolver, resolve it at every consumer or at none.** A write path and a read path that
  disagree about whether a value is resolved will agree perfectly under the identity-function
  mode that most tests use.

- ⭐⭐ **A RULE WAS SATISFIED *BY ACCIDENT* — THE RECURSION THAT WOULD HAVE BROKEN IT OPENED
  WITH A GUARD THAT HAPPENED TO RETURN EARLY — AND NO WIRE ROW CAN TELL THAT FROM
  CONFORMANCE.**
  *2026-11-02, companion item 33 (*a quorum's revocation of its own event is final*).
  Enforcement point:
  `tests/integration/test_companion_draft12_quorum.py::test_quorum_own_revocation_resolves_no_set_to_judge_it`,
  which spies on `_verifies_over` and asserts R′ is **never judged** while R is.*
  Item 33 requires that *"no statement about R counts … and **no verifier runs for one**."*
  This peer already answered correctly, and the reason was two call sites away: `_in_effect`
  consulted `_revoked(rev, …)` under the comment *"a revocation that is itself revoked does
  not kill"* — which item 33 says is **wrong** — and `_revoked` opened with
  `_set_in_effect(event)`, which is `None` for anything whose `kind` is not a quorum event.
  A revocation's kind is `revocation`, so **every such call returned `False` before looking
  anything up.** The recursion, the `on_path` cycle guard threaded through it, and the stated
  rule were all dead.
  ⛔ **Why *correct by accident* is a defect even when the answer is right.** The guard
  belongs to `_set_in_effect`, whose job is *"which set does this event put in effect"* — not
  *"is this statement final"*. A later change teaching it one more kind would have silently
  reopened item 31's takeover by another road, with the misleading comment still standing as
  the justification. **Finality is now by construction: nothing about R is looked up at all.**
  ⚠ **go hit the same ambiguity from the other side and said so** — its row passed before its
  own rework too, because the resolution bound stopped R′. *"So the row cannot tell by
  construction from by the bound."* **When two seats independently cannot distinguish
  conformance from luck with a wire row, the check belongs in-process** — assert the lookup
  does not happen, not that the answer is right.

- ⭐⭐ **PASSING AN ALREADY-RESOLVED SIGNER SET *AND* THE RESOLVER RESOLVES EVERY MEMBER
  TWICE. UNDER `concrete` THE RESOLVER IS THE IDENTITY FUNCTION AND NOTHING SHOWS; UNDER
  `identity-resolved` IT EMPTIES EVERY SLOT, AND A GENUINE CONTROLLER'S STATEMENT IS NOT VALID
  AS ITS GROUP'S.**
  *2026-11-02. The root cause go asked this implementation to find first — it had measured* five *fresh
  identity-resolved fixtures red at their **signed** controls and could not tell why.
  Enforcement point: `verify_k_of_n_signatures`'s docstring states the exclusion, and
  `test_companion_draft11_quorum.py::test_identity_resolved_set_resolves_to_the_controller`
  asserts the resolved set directly, separately from the end-to-end row.*
  `current_signer_set` returns the **post-resolution** set. Four call sites handed that set
  back to `verify_k_of_n_signatures` together with `resolver=`, which resolves per slot — so
  `identity-resolved` was asked for the controller **of a controller's peer hash**, found
  nothing, and dropped the slot. `concrete`'s resolver returns its input, so every
  concrete-mode row stayed green and the whole class looked like an identity bug.
  ⛔ **Two of the four sites were in different modules, and the second would have survived a
  fix aimed at the red row.** `quorum:verify` is the one the gate pointed at;
  `identity_verify_cert`'s K-of-N arm had it too, found only by grepping the call *shape*
  (`resolver=` beside a `current_signer_set` result) rather than the failing row. **A defect
  whose visibility depends on which plugin is installed is a class, not a bug** — sweep the
  shape.
  ⚠ **The tell was in the controls, and it is the general one.** go's report said *"every
  identity-resolved row fails at its **signed** control"*, and a control failing is a report
  about the fixture or the substrate, never about the rule under test. Four DRAFT-11 rulings
  were unmeasurable here until this was fixed, and all four looked like they needed building.
  ⭐ The one surviving test that still modelled the bad call shape (`test_tv_q1`) passed
  happily, because it is a `concrete`-mode row. **A green test can be the last place a defect
  is documented as correct usage.**

- ⭐⭐ **"FIND THE LIVE X" IS NOT "FIND X". LIVENESS ANSWERS *WHAT ELSE EXISTS* AND NEVER
  CHECKS THE SUBJECT'S OWN SIGNATURE — SO A PREDICATE BUILT OUT OF LIVENESS ALONE ADMITS ANY
  STATEMENT AN ATTACKER CAN BIND, WITH NO KEY INVOLVED ANYWHERE.**
  *2026-11-02, go's `ROUTING-2026-11-02-b` §3 and §3a; three live sites here, three at go.
  Enforcement point: `tests/unit/test_liveness_is_not_validity.py` — an AST gate over every
  call to `is_attestation_live` / `has_live_transitive_descendant` / `is_self_revoked` in
  `entity-handlers`, which fails any site that passes no verifying `admissible=` and is not in
  a ledger row naming what verifies instead.*
  `is_attestation_live` is deliberately silent about its subject: §4.3 asks *is anything
  superseding or revoking this*, and `:create` deliberately does not validate a signature
  either (§6.1). Item 15 rules that the statements which **change** the answer — a successor, a
  revocation — must verify; it says nothing about the subject, and the three readers here each
  read that silence as permission. What it reached:
  **(1) `walk_cert_chain_to_current_controller`** — one unsigned
  `{attesting: I, attested: X, function: controller}` made X the controller of member I in
  **every** identity-resolved group I belongs to. **(2) ROLE §4.7 recognition** — two unsigned
  certs got a connecting peer past `identity_required` onto a real connection cap; ROLE §4.7
  already said *signed*, so this one was nobody's ruling to make. **(3)
  `_enumerate_live_controller_certs`** — `:configure` minted a live peer→controller
  **capability** for a key nobody vouched for, and the same set is what a binding is tested
  against, so one unsigned cert re-bound a revoked grantee.
  ⛔ **Fixing them one at a time is what lets the fourth one ship**, which is why this is a
  gate and not three patches. go reached the same conclusion independently and its sweep is
  the one line of its packet worth copying verbatim: *"list every call to your liveness check
  outside the attestation substrate, and require each to verify the statement too, or to say
  where that happens."*
  ⚠ **The verifier has to be IDENTITY's narrowing, not the substrate default** — the default
  is *verified as its own `attesting` party's*, which is single-signature, and an identity
  cert's `attesting` is a quorum, which has no key and which no signature names as `signer`.
  The default refuses every genuine controller cert. ROLE reached for plain liveness partly
  *because there was no exported verifier it could reach for instead*; `identity_admissible()`
  is now public for that reason.
  ⭐ **And one check believed to have teeth turned out not to have any.** `:configure`'s phase 3
  (`403 controller_invalid`, *"re-verify each live controller cert as defense-in-depth"*) is
  now unreachable for an unsigned cert, because phase 2 excludes it first — so its row became
  item 28's `200, caps: []` instead. Said out loud rather than left, because a check you
  believe in that cannot fire is worse than a missing one.

- ⭐⭐ **VERIFYING IS NOT OCCUPYING: A SIGNATURE THAT VERIFIES IS A VERIFIED SIGNATURE AT *ITS
  OWN* SLOT, AND TREATING IT AS THE INCUMBENT ANYWHERE ELSE HANDS "NEVER DISPLACED" TO A
  BINDING THAT WAS NEVER VALID THERE.**
  *2026-10-21, go's P-3 (`ROUTING-2026-10-21-a` §2), offered as *"worth one line"* and it was.
  Enforcement point: `signature_binding.py::bind_verified_signature`'s conflict arm, plus
  `test_s10_verify_before_bind.py::test_a_verified_signature_at_another_peers_slot_does_not_protect_it`
  and its teeth control beside it.*
  S-10's pair is *"verified beats unverified, and a verified binding is never displaced"*, so
  the conflict arm has to know whether the incumbent verifies. It asked exactly that and
  nothing more — and a signature sitting at **another peer's** slot verifies. The bind path
  cannot produce one (it derives the slot), which is precisely why the conflict arm was written
  as if it could not exist; a restored tree, a migration or a future handler can leave one, and
  this implementation's own `tree:put` answered `200` for that shape until `odr3`. The consequence is the
  worst kind: the genuine signer is locked out of its own slot **permanently**, with every
  local row green.
  ⭐ **Two seats had the mirror-image defect in the same week and neither is this one.** rust
  and go judged the occupant by the **carried** signature's signer, so a same-key second
  `system/peer` made a *verified* occupant read as unverified and it was reclaimed (go's R-1).
  We resolved the incumbent's own signer already — so the same rule, read three ways, produced
  three different defects, and **no seat's fix list predicted another's.**
  ⚠ **And the line does not close keystone's F173**, which is the same seam one level down: the
  relabel derives the *same* peer_id, because `signer` is not covered by the signature bytes.
  Carried as `SA-PY-99`; the remedy on the table is to extend F170's *"the identity entity"* to
  §3.5, and F170 is already built here at §4.7, so it is one call site when ruled.

- ⭐⭐ **A DECLARATION WRITTEN FROM A HANDLER'S TYPICAL PATH DESCRIBES A HANDLER THAT DOES NOT
  EXIST. S-15 MADE EVERY BUILT-IN DECLARE, AND EACH DECLARATION WAS WRITTEN BY READING ONE
  CODE PATH.**
  *2026-10-19, PASS 7's five route/relay reds. Enforcement point:
  `tests/unit/test_a_sub_dispatching_builtin_declares_its_authority.py` — a bare `ctx.execute(`
  site in a handler's module and an empty declaration cannot both be true.*
  `builtin_scopes` gave `system/relay` an **empty** own grant with the reason *"the terminal hop
  re-enters the destination's own inbound EXECUTE entrypoint; it authors nothing."* **Every word
  of that is true, and it is about one of the handler's two hops.** RELAY §3.1.1's
  *intermediate* hop authors a new `forward-request` EXECUTE naming the next relay and sends it
  with `ctx.execute`, so §1.4 PD-2 reads that grant as the authority for it — and an empty grant
  supplies Dimensions 1-3 with nothing. Every intermediate hop was refused `403` before the dial,
  for as long as S-15 has existed here.
  ⛔ **The shape to distrust is a declaration whose REASON is a sentence about behaviour** —
  *"it authors nothing"*, *"it writes its own subtree"*, *"it is pure over what it is handed"*.
  Each is a claim about every path through the handler, and it was arrived at by reading the
  path the author had in mind. Twenty-four were written in one sitting (revision 14) and the
  table is worth re-auditing against *call sites* rather than against intent.
  ⭐ **Which is now mechanical, and that is the point:** the authority for `ctx.execute` is
  always `ctx.handler_grant`, so a module containing a bare `ctx.execute(` whose pattern
  declares nothing is a contradiction a reader can find without running a peer. The check reads
  the pattern → module mapping off a **built peer's registry**, so a handler cannot drift out of
  coverage.
  ⚠ **`execute_with_capability` is excluded deliberately** — it spends a capability the caller
  presented, and §6.2 says such a grant *"authorizes nothing by itself."* `system/compute` is
  exactly that shape and is gate-green, so counting the two forms together would have needed an
  allowlist on the check's first run. **A check whose first run needs an exception is measuring
  the wrong predicate.**

- ⭐⭐ **A REFUSAL AND A DEAD SOCKET ARE THE SAME OBJECT UNLESS THE REFUSAL CARRIES A CODE — AND
  THE PRODUCER IS THE ONLY PLACE THAT CAN SAY WHICH IT IS.**
  *2026-10-19. Enforcement point:
  `tests/integration/test_route.py::test_pd2_denial_carries_capability_denied` (the producer) and
  `::test_a_refused_forward_is_not_reported_as_queued_fallback` (the reader).*
  `_dispatch_local_execute`'s PD-2 denial returned `ExecuteResult(status=…, error=<prose>)` with
  **no `code`**, which is precisely the field `ExecuteResult.code` was added for — arch routed
  its absence to us in `2026-10-01-d` §4.3 — and then the gate, the one caller that most needs
  it, was never given one. A transport failure returns `502` + `bad_gateway` + no body; the
  denial returned `403` + no code + no body. **A reader holding only `ok` and `result` cannot
  tell them apart**, and `system/relay`'s reader did not: it answered `200 queued-fallback` to a
  refusal, claiming a delivery queued for a hop it was not authorized to make.
  ⭐ **The fix belongs at the producer even though the symptom is at the reader.** Each reader
  that compensates invents its own discriminator from the prose message, and they drift; one code
  at the refusal site serves every reader. The general form: **an in-process refusal that any
  caller must discriminate carries its §3.3 code where it is raised.**
  ⚠ **And the fallback must be gated on the POSITIVE evidence**, not on *"everything that is not
  success"*. §6.2.1 is conditioned on unreachability, so unreachability has to be
  establishable — here the transport's own `502`/`bad_gateway` — which is the mirror of go's
  `errors.Is(err, ErrDestinationUnreachable)`. A fallback reached by elimination fires for every
  cause nobody enumerated, and silently.

- ⭐ **`peers` IS THE ONE DIMENSION WHERE *DECLARING IT* AND *WIDENING IT* LOOK IDENTICAL — AND
  READING THE PROHIBITION AS A BLANKET ONE IS WHAT KEPT THE RELAY EMPTY.**
  *Candidate, 2026-10-19. Enforcement point: `builtin_scopes._g_at_any_peer`, which is the one
  constructor that sets `peers` and carries the argument in its docstring.*
  `builtin_scopes._g` omits `peers` on purpose, under a docstring quoting `peers: ["*"]` as
  *"specifically wrong … the one direction that must not be widened"*. The landed text is
  narrower than that: §5.2 Dimension 4's note says the absent-field default exists to stop *"an
  **unscoped** grant authorizing an outbound sub-dispatch at a peer it was never scoped to"*,
  and §3.6 names `peers: ["*"]` as the spelling for *"full cross-peer coverage"* in a cap that
  means it.
  ⛔ **So the prohibition is about grants nobody scoped, and S-15 is the rule that a handler gets
  exactly what it DECLARES.** A handler whose function is dispatch at a peer it is *handed* — a
  relay's next hop comes from the source route, the route table or the caller — cannot enumerate
  its targets at build time, and declaring the dimension is the honest statement. What bounds it
  is Dimensions 1-2 (`system/relay`, `forward`, nothing else) and the **next hop's own**
  `relay-forward` check, which is where RELAY §5.2 puts the abuse bound: *"each relay in `route`
  independently enforces `relay-forward`."*
  ⚠ **Read the spec sentence before honouring a paraphrase of it in our own docstring.** The
  paraphrase was load-bearing for a wrong decision for as long as S-15 has been built here, and
  it is in a file whose whole job is to be the auditable table.

- ⭐ **BINDING AT THE RIGHT PLACE AND ANSWERING ABOUT THE WRONG ONE: A SILENT REDIRECT REPORTED
  AS SUCCESS.**
  *2026-10-19, go's `odr3`. Enforcement point:
  `tests/unit/test_s10_verify_before_bind.py::test_a_strangers_signature_is_refused_at_another_peers_slot`
  and its admitted twin.*
  go reported *"the peer BOUND a stranger's signature at the destination's slot."* **Nothing was
  mis-bound.** `_put_signature_through_s10` already derived the slot from the signature's
  resolved signer rather than from the URI — its own comment says a path naming one peer and a
  `signer` naming another *"must not bind under the path's spelling"* — and the signature landed
  at the stranger's own slot, where a resolver reading the destination's slot never finds it. The
  security property held and every local row stayed green.
  ⛔ **What was wrong is the ANSWER: `200`, for a `put` at a path that stayed empty**, with the
  real path in a result field nobody reads. §4658 gives one slot per (signer, target), so a
  write naming another slot is a request the operation cannot perform, and the honest answer is a
  refusal.
  ⭐ **The class: an operation that silently relocates a caller's write and reports success.**
  It is invisible to a test that then reads the *derived* path — which is what every row above
  this one did, because they drive the binder, which derives the slot and therefore cannot
  disagree with one. **The disagreement is only representable one level up, at the boundary
  where a caller names a path**, and that boundary had no row.
  ⚠ Compare the **whole** path, not the peer segment: it costs nothing and also refuses a
  signature over target T filed at the slot for T'.

- ⭐⭐ **SWEEP FOR THE QUESTION, NOT FOR THE STRING — THE F159 SWEEP SAW SEVEN SITES AND THE
  CLASS HAD EIGHT.**
  *2026-10-19, post-`0.8.3.29` F160. Enforcement point:
  `tests/integration/test_reciprocal_grant.py::test_a_decoy_granter_signature_sorted_first_does_not_deny_the_grant`
  and its paired refusal; the fixed site is
  `entity_core/peer/reciprocal.py::_verify_granter_signature`.*
  §5.2's rule is that **every** check that a named signer signed a target, with candidates from
  `included`, holds when ANY candidate verifies. We swept it in the previous round and reported
  seven sites fixed. The eighth was `_verify_granter_signature`, which **inlines** the walk: it
  found the first signature matching `(target, signer)`, verified it, and `raise`d **inside the
  loop**. `target` and `signer` are ordinary data members, so a decoy carrying the honest pair
  and 64 garbage bytes costs no key and denied a legitimate reentry grant.
  ⛔ **The sweep missed it because the sweep was for a helper.** F159 was read as *"audit the
  signature-lookup helpers and make them plural"*, and this site calls no helper. go reframed
  F160 as **a question to ask of every verification** — *"is anything selected before the
  verify runs?"* — and asking that of each of the sixteen `verify_*` call sites in the tree is
  what found it. ⚠ **A class defined by its remedy enumerates the sites that already have the
  remedy's shape.** Define it by the defect.
  ⚠ Deterministic here, as every F160 site is: `included` is a list in the received
  map's order (ECF §1.3), so the attacker chooses what is examined first. go reports its own as
  *"about half the time"* — a property of Go's map iteration, not of the rule.

- ⭐⭐ **A SELECTION THAT BECOMES A QUANTIFIER BREAKS EVERY DOWNSTREAM READER THAT RE-DERIVED
  THE SELECTION — AND THE COMMENT DEFENDING THE COUPLING WILL BE TRUE BY ACCIDENT.**
  *2026-10-19, F160 at §4.7. Enforcement point:
  `tests/unit/test_session_proof_and_first_frame.py::test_the_verified_identity_is_returned_rather_than_re_selected`;
  the fix is `protocol/first_frame.py::verified_first_frame_identity`, which RETURNS the
  candidate that verified.*
  §4.7's identity check took the first `system/peer` in `included` and judged only that one, so
  a planted identity sorted first ended the handshake — *"any failure ends the session with no
  frame."* The fix is the quantifier. **But `peer/connection.py` then re-scanned `included` for
  the first `system/peer` to record as the responder's identity**, under a comment reading *"the
  same key by construction — not a second lookup that could resolve to a different one."*
  ⛔ **That sentence was true only because both ends used the same first-match rule.** Making
  §4.7 any-candidate while leaving the re-scan would have let the verified key and the
  **recorded** key be two different entities — the original defect with the attacker's entity
  moved to the *trusted* side of the check. So the verifier hands the candidate back and the
  reader takes it.
  ⚠ **The shape, not this pair: when a selection becomes a quantifier, grep for everyone who
  re-derived the selection.** A coupling held together by *"we both happen to pick the same
  one"* is invisible until one side moves, and the comment asserting it is safe is the thing
  that stops you looking.

- ⭐⭐ **TWO FIELDS FOR ONE FACT, WHERE THE DEFAULT IS THE COMMON CASE, IS INVISIBLE UNTIL A
  SECOND VALUE EXISTS — AND IT DEFAULTED TO THE ANSWER THAT FAILS OPEN.**
  *2026-10-19, go's `session_own_request_without_expires_at` over `plain`. Enforcement point:
  `tests/unit/test_the_plain_binding.py::test_the_binding_is_recorded_in_exactly_one_field`,
  which asserts `PeerConnectionState` has no `channel` field of its own.*
  The binding a connection runs over had **two homes**: `conn_state.connect.channel`, written by
  whichever `_establish_*` ran, and a second `PeerConnectionState.channel` defaulting to `ecs`.
  Three writers across the two — `ecs`, `plain`, and the HTTP path's
  `PeerConnectionState(channel=UNBOUND_POST)` — and §4.2a's `_request_is_unprotected` read the
  *second*. So it saw `http-post` correctly and **`ecs` for every TCP connection**, `plain`
  included: an own-session request over `plain` was judged channel-protected and executed with
  no `expires_at`, where §4.2a requires `400 invalid_request`.
  ⛔ **Every line of the §4.2a logic was correct. It was reading a different fact with the same
  name.** `SECURE_BINDINGS` was right, the predicate was right, the plain handshake recorded its
  name — and the field the predicate read was never written.
  ⚠ **Nothing could fail while one binding was registered**: the dead field and the live one
  agreed on every connection. The comment that used to sit on the duplicate argued it was safe
  *because* only `ecs` existed — the condition that stopped holding the day `plain` landed. **A
  duplicated field is a defect while it still agrees**; the fix is the deletion, not a second
  assignment.
  ⭐ **The grep that finds the next one:** for any fact with a *secure*/*permissive* axis, ask
  *how many fields hold it, and which one does the security predicate read?* A constructor
  keyword (`PeerConnectionState(channel=…)`) is a writer that a `grep '\.channel = '` does not
  see, which is why the first census here found "zero writers" and was wrong.

- ⭐⭐ **FIXING ONE HALF OF A TWO-SIDED RULE EXPOSES THE OTHER HALF, AND THE TWO WERE MASKING
  EACH OTHER PERFECTLY.**
  *2026-10-19, §4.2a. Enforcement point:
  `tests/integration/test_the_plain_binding_on_the_wire.py::test_a_whole_session_completes_over_plain`,
  whose status assertion is now the send-side row; the fix is the `expires_at` authored in
  `peer/connection.py::Connection.execute`.*
  §4.2a binds both ends: an unprotected request **must carry** `expires_at` (sender) and **is
  refused without one** (receiver). The receive side read a field nothing wrote, so every
  binding looked secure; the send side therefore never needed a deadline and authored none **on
  any binding**. Fixing the receiver turned our own suite red: this peer's dialer emitted
  requests its own responder refused `400`, and so would go's and rust's.
  ⚠ **go's gate could not see the send-side half.** Pass 6 drives requests *go* authors at a py
  peer; our dialer is exercised only by our own suite and by a py-as-A multi-peer pass. *"Our
  own writer's behaviour under a counterparty's load"* is the seam the session round named, and
  this is another member of it.
  ⭐ **So: when a rule has a sender clause and a receiver clause, build and measure both in one
  change.** Landing either alone turns a green suite red and reads as a regression in the fix.


- ⭐⭐⭐ **THE SAME RULE, THE SAME DEFECT, AND TWO DIFFERENT EXPLOITABILITIES — BECAUSE ONE SEAT'S
  MAP ORDER IS RANDOM AND OURS IS THE SENDER'S.**
  *2026-10-18, F159 (§5.2 `signature_verifies`, 0.8.3.29). Enforcement point:
  `tests/unit/test_f159_any_verifying_signature_suffices.py`, and the TYPE
  `SignaturesBySignerFinder` — the injected locator returns `list[dict]`, so no call site can
  commit to a candidate.*

  F159: a lookup that takes the **first** signature it finds over a target and then verifies
  only that one. `included` is outside the signed root, so anyone who can add to it — a carrier
  of a carried request, anyone on the path over a binding that is not secure — plants one that
  is found first, and an honest request is **denied**.

  go had it at four sites and reported the exposure honestly: *"go reads `included` in Go's map
  order, which is random per iteration. So the planted signature denied an honest chain only
  when it came first, and every honest test passed."* About half the time. A coin.

  ⛔ **Here it was DETERMINISTIC, and nothing in the shared finding says so.**
  `Envelope.included` is a **list in the received map's order**, which is ECF §1.3 key order —
  so an attacker who grinds a decoy whose `content_hash` sorts below the real signature's wins
  **every time**, at the cost of a few hundred SHA-256s. One packet, reliable denial.
  `test_the_attack_is_deterministic_on_this_seat` drives a real ECF round trip and measures it
  rather than asserting it.

  ⚠ **The transferable rule: when a sibling reports a defect as intermittent, ask what makes it
  intermittent THERE before you accept the severity.** *"About half the time"* is a property of
  Go's randomized map iteration, not of the rule — and a Python seat, a C seat, or anything that
  preserves wire order converts the same code into a deterministic one. **A severity estimate
  travels worse than a defect does.**

  ⭐ **And the arch/go list was FOUR sites; this implementation had SEVEN.** The four named (single-sig
  link, multi-sig link, multi-sig root, writer check) plus: **the request's own signature** —
  which go had right and we did not, and which is the one a bare `401` reaches — **the session
  proof's verification** (§4.6 step 2; one planted signature ends the handshake at *both* ends,
  because §4.7 says *"any failure ends the session with no frame"*), the multi-granter
  withdrawal counter, and the initiator-side capability-signature check. The received list is a
  starting point; only the seat's own enumeration can discharge it. *(Third time this exact
  sentence has been earned here — rust's §5 lesson, the default-self-grant census, and now
  this.)*

  ⚠ **`plain` is what made the proof site reachable, and it was built in the same round.** Over
  `ecs` the channel keeps a path attacker out of `included` entirely. **Building the unprotected
  binding BEFORE trusting the object-level protections is the order that finds this**; the other
  order ships it.

- ⭐⭐⭐ **A DEFAULT THAT IS WIDE ENOUGH TO SATISFY EVERY CHECK IS DOING JOBS NOBODY WROTE
  DOWN, AND YOU FIND OUT HOW MANY BY DELETING IT.**
  *2026-10-12, core rev 14 S-15 (*no handler receives a scope it did not declare*).
  Enforcement point: `entity_core.capability.builtin_scopes` — one table, a reason per entry,
  and `tests/unit/test_s15_no_default_self_grant.py` asserts every entry carries one.*
  §6.2's default self-grant — `handlers: ["*"]`, `operations: ["*"]`, `resources: ["/*/*"]` —
  was *"a grant no one asked for"*, and revision 14 deletes it. Deleting it left our **unit
  suite green** and took **174 integration rows** down. go's shape was 56 gate checks with a
  green unit suite.
  **go named three readers; our own census found five**, and the two extra are ones no routed
  list could have named:
  * the `*` **storage handler delegates every operation to `system/tree`** through
    `ctx.execute`, so its own grant is sub-dispatch authority. Symptom: `403 "Capability
    doesn't allow put on handler system/tree/"` on every storage write.
  * **`system/network` reads its grant in both senses at once** — the authority for a
    `subscribe` sub-dispatch *and* `propagated_caller_capability`, deliberately, because §5.3
    records `subscriber_identity` from the caller capability's `grantee` and a handler grant
    is self-granted, which is what makes its lifecycle subscriptions self-owned rather than
    owned by whichever remote drove `maintain-peer`. It also **re-enters its own operations**
    through a delayed self-advance, so its grant names `system/network` and `maintain-peer`.
    Symptom of the last one: **zero dials** — the graph silently stops reacting to a demotion.
  ⭐ **The method is the transferable part, and it is rust's quantifier lesson applied to a
  different rule:** *"here are the sites at my seat"* is a courtesy, not a boundary. The
  question to run is **"list every site that READS a handler's own grant, and ask what for"** —
  not "which handlers look like they need authority". rust received a four-item list and found
  six; we received three kinds and found five.
  ⚠ **And a related trap at the other end:** `ctx.deliver_async` authorized an inbox delivery
  with the **serving** handler's grant. Any handler can be the deliverer (the caller puts
  `deliver_to` on an ordinary EXECUTE), so under the default every handler happened to hold
  `system/inbox:receive`. The fix is not to widen a handler but to use the authority the
  caller already supplied — INBOX §4.1's `deliver_token`. **When a check passes vacuously,
  ask which principal it was supposed to be asking about.**

- ⭐⭐⭐ **A BOUNDED STORE OF RECORDS THAT MAY STILL MATTER IS FAIL-OPEN BY CONSTRUCTION, AND
  PROMOTING AN ENTRY ON FIRST USE NARROWS THE WINDOW WITHOUT CLOSING IT.**
  *2026-10-09, core post-`0.8.3.25` rev 9 S-7, filed as `SA-PY-82`; **ruled 2026-10-09 as
  A-32 and the mechanism was withdrawn, not patched** (rev 10). Enforcement point: there is no
  cache — `MarkerCache`, `Peer.promote_cached_marker` and `revoke-result.cached` are deleted,
  an unresolvable revoke is `404 target_unresolved`, and
  `tests/integration/test_s7_durable_write_bound.py::test_an_unresolvable_revoke_records_
  nothing_then_the_chain_binds` drives the replacement end to end.*
  Revision 9 held a revoke whose target **the revoker** could not resolve to a chain rooted
  here in a bounded LRU, answered `200 cached: true`. **The holder's view is not the
  revoker's**: a holder presents the whole chain, because that is how it gets authorized. So a
  token was unresolvable at revoke time and resolvable at use time, and the record that
  cancels it was evictable while the authority was live. Add the rule the same revision
  upholds — *"a revocation is **never refused** for want of a budget"* — and any identity able
  to reach case (a) sends `declared_size` revokes of hashes that resolve to nothing, evicts
  the operator's genuine record, and the revoked token **is honoured again**.
  ⭐ **The tell was an asymmetry between two sections, not a symptom.** S-9's cache has a
  promotion rule (*"bound if the key gains authority while cached"*); S-7's did not. Two
  caches, one sentence, and the missing one is the hole. **When a design has two instances of
  the same structure, diff them** — the rule that appears once is either redundant there or
  missing here.
  ⛔ **AND THE REMEDY WE PROPOSED — PROMOTION — WAS WRONG, IN A WAY OUR OWN ROW COULD NOT
  SEE.** Binding the record the moment the walk resolves the link it names closes the window
  **after** the first use; a flood *between* the revoke and that use still evicts it. Our
  end-to-end row drove **revoke → use → flood** and never **revoke → flood → use**, so it was
  green on a fix that was half a fix. Arch upheld the defect and deleted the tier: *"a bounded
  store of records that may still matter cannot be made safe by promotion."*
  **The generalization, and it is the one to carry:** when you are about to make an evictable
  store safe, the question is not *when do I promote an entry* but *why is anything evictable
  here at all*. A record whose lifetime cannot be known is written on this peer's own decision
  or **refused** — and a refusal tells the counterparty more than a `200` it may later
  discover was forgotten.

- ⭐⭐ **A RULE STATED ABOUT A TOKEN IS UNENFORCEABLE IF YOUR GRANT ASSEMBLY NEVER PUT THE
  OPERATOR'S ENTRY IN THE TOKEN — AND AN OPEN-ACCESS SHORTCUT THAT *RETURNS* INSTEAD OF
  *UNIONING* IS EXACTLY THAT.**
  *2026-10-10, core rev 10 §7 (A-33), filed as `SA-PY-86`. Enforcement point:
  `Peer._get_grants_for_peer` unions `_read_exact_policy_grants_for` onto the `debug_mode` and
  `admin_peer_ids` branches, driven by
  `tests/integration/test_the_declared_seams.py::test_an_open_access_shortcut_does_not_shadow_
  the_operators_entry`.*
  `_get_grants_for_peer` answered `debug_mode` / `admin_peer_ids` with the peer's default
  grants and **returned before consulting the policy table**. That reads as a widening —
  *"give this peer everything"* — and it is also a **subtraction**: the operator's exact-match
  entry never reaches the minted token. Harmless while every rule read the policy *tree*;
  fatal the moment a rule reads the **token**, which is what revision 10's seam rule does. The
  symptom is a `403` at a caller the operator explicitly named, on the one posture a
  conformance run uses (`--debug`), with nothing in the refusal saying the grant it wanted was
  dropped two layers earlier.
  ⚠ **go hit the mirror of it**: its harness's single `system/validate/*` entry was dropped
  from its token by the **advertisement filter**, and *"nobody saw it"* because the lookup the
  ruling withdrew had been standing in for the grants. Two seats, two layers, one shape.
  **An open-access shortcut may widen what a peer receives; it must never subtract what the
  operator wrote down.** And when a ruling moves a predicate from *"look it up"* to *"read the
  token"*, re-ask every step between the operator's act and the token.

- ⭐⭐ **A FALLBACK IN A PREDICATE THAT DERIVES AN AUTHORIZATION *FRAME* IS A WIDENING, NOT A
  DEFAULT — AND "IT COLLAPSES TO THE SELF-ISSUED CASE" IS TRUE OF SOME LIMBS AND FALSE OF THE
  ONE THAT MATTERS.**
  *2026-10-10, core rev 10 S-10 (A-41), filed as `SA-PY-88`. Enforcement point:
  `capability/checking.py::granter_frame_peer_id` returns `None` for a present-but-
  unresolvable granter and every call site refuses; pinned by
  `tests/unit/test_pr8_granter_aware_canonicalization.py::TestGranterFramePeerId::test_an_
  unresolvable_granter_is_none_and_the_caller_refuses`.*
  §PR-8 frames a capability's bare `*` resource patterns on **its granter's** namespace. The
  predicate had three fallbacks to `local_peer_id` under one comment saying each *"collapses
  to the correct self-issued frame"*. Two of them do — an **absent** granter has nothing else
  to frame, and a **multi-valued** one is local by construction (§5.5 M6 + S-11 (1)). The
  third, *present and unresolvable*, is a **foreign** grant whose namespace we cannot name,
  and framing it locally means a foreign `*` covers our whole tree. Revision 9 made it
  reachable: carriage persists nothing, so a foreign granter's identity exists only in the
  request's `included`, and a consumer reading the store alone finds nothing.
  **Read a multi-limb fallback limb by limb.** One sentence covering three cases is where the
  one that is wrong hides — and the comment asserting they are all the same is the
  highest-value line in the file to test against.

- ⭐⭐ **AN IDEMPOTENT MINT PLUS CONTENT ADDRESSING PLUS A MILLISECOND STAMP MEANS A FRESH
  TOKEN CAN BE BORN REVOKED — AND REUSE CAN HAND BACK ONE THAT ALREADY IS.**
  *2026-10-09, core rev 9 (go's trap T-2 / its unruled R9-3). Enforcement point:
  `handlers/connect.py::_handshake_token_is_reusable` and `_mint_unrevoked`, with four rows in
  `tests/unit/test_rev9_lifetime_replaces_the_quota.py`.*
  Landed R3a says two handshakes resolve to the same token. Revision 9 then asks a holder to
  **revoke its own handshake token** (K-23). Three things go wrong at once: reuse hands back a
  revoked token; reuse hands back one with almost no life left, so reconnecting stops being a
  way to stay authorized; and reuse hands back one minted under a clock since set back, which
  is not-yet-valid on the clock we judge it on. Below all three: a **fresh** mint in the same
  millisecond has identical bytes — `{grants, granter, grantee, created_at, expires_at}` — so
  identical hash, so **the marker that revoked the old one names the new one**.
  ⭐ **We step `created_at` BACKWARD where go steps forward**, and the reason is worth keeping:
  forward can mint a token that is *not yet valid* (`created_at = F + 1` fails S-8's *started*
  test), and only the declared skew saves it. Backward is strictly in the past. The value is
  local policy, so the divergence is unobservable — **a better local choice that no probe can
  see is still worth routing**, because the other seat's reasoning is what you are correcting.

- ⭐ **A STATUS CODE THAT DEPENDS ON WHETHER AN UNRELATED PARTY'S IDENTITY WAS CARRIED IS A
  BUG EVEN WHEN BOTH CODES ARE DEFENSIBLE.**
  *2026-10-09, rev 8 R-i — our `SA-PY-81`, ruled in our favour. Enforcement point:
  `protocol/auth.py` (match before resolve) + the split vector in
  `tests/integration/test_authz_error_codes_v7_71.py`.*
  We filed this as a **code collision** between a landed vector (resolution precedes matching
  → `401`) and S-7's prose (`403`), and held the landed one. Arch's reason to move was one we
  had not made: under request scoping, resolution-first made the code depend on **what some
  other party happened to carry**, so the same refusal answered `401` or `403` by the contents
  of an irrelevant field. *"Resolving a grantee that is about to be refused for not being the
  author is work with no verdict in it."*
  ⚠ **And the ruling's wording caught something our own reading had missed.** *"Absent, zero
  or not a well-formed hash"* is **three** cases, and a **zero** hash is *well-formed* — right
  length, right format byte — so it sailed past a well-formedness check and was refused as a
  mismatch. Two predicates were needed, not one: `_is_well_formed_hash` **and** a zero test.
  **When a ruling enumerates cases, build the enumeration, not your paraphrase of it.**

- ⛔ **RETIRED 2026-10-09 — the quota these next two entries are about is WITHDRAWN** (rev 9,
  §15.1), with `charged_to`, the chosen set, and every rule conditioned on them. They are kept
  for the two lessons that outlived the mechanism: **a charge is a write, so it obeys the
  same read-durable-state-first rule**, and **a bound nobody designed whole grows one patch per
  revision**. Neither is about quotas.

- ⭐⭐ **A QUOTA CHARGED PER THING CARRIED, NOT PER THING WRITTEN, EXHAUSTS ITSELF ON THE
  ENTITIES EVERY REQUEST RE-CARRIES — AND THE SYMPTOM IS FOUR REVOCATION ROWS RED.**
  *2026-10-08, core post-0.8.3.25 rev 7 R-1. Enforcement point: the slot read in
  `Peer._bind_envelope_signatures` (charge only when the slot does not already hold this
  signature), plus `tests/unit/test_rev6_rev7_the_rest.py::test_the_quota_count_rebuilds_
  from_charged_to`.*
  S-7's durable-write bound counts each binding against the chosen party's quota. The first
  build charged **per signature in `included`**, before looking at anything — and every
  request on a connection re-carries the same entities (the connect capability's own
  signature, the granter identity's). One operator-chosen harness burned its whole 1,024-write
  quota inside a few hundred checks, after which **every case-(b) revoke answered `429
  rate_limited`**: `revocation_by_granter_without_revoke_cap`, `_of_expired_link`,
  `_of_widened_link`, `revocation_case_b_marker_charged_to_root_grantee`. Four rows about
  revocation, none about quotas, and the local suite could not see any of it — a quota only
  empties under traffic.
  ⭐ **go had already written the rule down and we read it as being about something else**
  (`-08-b` §4.1): *"decide what to persist from the durable state."* We applied it to the
  *what*, not to the *accounting*. **A charge is a write, so it obeys the same rule**: read
  the slot, and a signature already bound is not a durable write and not a charge.
  **The general shape:** a bound whose unit is *"things presented"* rather than *"state
  added"* is not a bound on growth, and on a long-lived connection the two differ by orders of
  magnitude. When a quota exists, ask what one unit of it buys and whether the caller can make
  the same purchase twice.

- ⭐⭐ **"HAS THIS PEER ALREADY COMMITTED TO X" READ FROM DURABLE STATE ALONE IS CIRCULAR WHEN
  THE COMMIT IS WHAT THE PREDICATE GATES.**
  *2026-10-08, core post-0.8.3.25 rev 7 R-1/S-7. Enforcement point:
  `capability.durable_write._signed_here_for_request` vs `_signed_by_local` — two functions,
  deliberately, so the two questions cannot be confused.*
  S-7 makes a constituent of *"a multi-granter root whose group this peer holds, **or whose
  root this peer has signed**"* an operator-chosen party. We read *"has signed"* from the tree
  only, which is right for the **acceptance** condition and **fatal** for the
  **chosen** one: not bound → not chosen → R-1 does not ingest → never bound. Four
  `multisig.withdrawal_*` rows red against a root this peer had signed and admitted, because
  the only record of the signature was the request that carried it.
  **The break is which question is being asked.** *"Did we sign it"* is answerable from the
  request — only our key can produce that signature, and S-11 (1) lets a co-sign path produce
  one only for a group we held, so its existence is the record. *"Have we already committed
  to it"* is not, and must read the store (that is go's trap, the one above). The two are one
  sentence in the spec and two functions in the code.
  **The general shape:** a predicate that gates a write and is also answered *by* that write
  is circular, and the circle is invisible in-process — in a unit test the install and the
  read share one store. Ask of every *"have we already"*: can the thing it gates be the only
  way the answer becomes true?

- ⭐ **A THRESHOLD COUNT USED AS A SIGNATURE CHECK REFUSES THE PRE-THRESHOLD CASE A LATER ARM
  EXISTS TO SERVE.**
  *2026-10-08, S-7 rev 6 #2 (`SA-PY-78`, taken). Enforcement point:
  `capability.revoke_authority.case_b_authority` — the withdrawal is decided **before** check
  1 — plus `tests/unit/test_s7_case_b_revoke.py`'s five withdrawal rows.*
  Case (b)'s check 1 is *"every link's signature verifies against its `granter`"*, and for a
  multi-granter root the natural reading is the threshold count. S-7 then says *"a withdrawal
  does not wait for the root to reach `threshold`"* — so the generic check refused the
  specific case, and the specific case is the one the feature exists for: *"a constituent who
  signed during the approval window and then learns the coordinator is compromised must be
  able to withdraw before the last signature arrives."*
  We filed the refusal as `SA-PY-78` and go reported the identical behaviour for the identical
  reason. **Two seats converging on a refusal was not agreement that the clause was wrong** —
  arch gave the clause a referent and the count had to move out of the way.
  **The general shape:** when a spec has a general rule and a named exception, check that the
  general rule's *implementation site* is not upstream of where the exception is decided.
  Ordering, not logic, is what makes an exception unreachable.

- ⭐ **A SCOPE CHECK THAT ALSO REFUSES AN EXPIRED CAPABILITY MAKES EVERY EXPIRY A SCOPE
  DENIAL, AND THE BELT-AND-BRACES IS WHAT DOES IT.**
  *2026-10-08, core post-0.8.3.25 rev 7 G-1. Enforcement point: the four
  `temporal_validity(...)` gates in `capability/checking.py` now refuse `malformed:` only.*
  Four scope predicates (`check_handler_scope`, `check_resource_scope`,
  `check_path_permission`, `find_matching_grant`) opened with *"temporal validity:
  representability, then bounds … fail closed here, and refuse with the §5.2 disposition at
  the chain walk."* Defensible as defence in depth, and **it pre-empted the code**: with
  S-5's order split into *chain → scope → validity → revocation*, an expired capability that
  **does** cover its target was refused by the scope step as `403 capability_denied` before
  the validity step could call it `capability_expired`. go measured both halves
  (`authz_expired_1`, `validity_empty_interval_expired`) and the deferral we had just built
  for G-1 was invisible behind them.
  **Representability stayed.** CAP-6a makes an unrepresentable timestamp *malformed*, which is
  not a validity verdict — a token no conformant peer could have encoded grants nothing at any
  step. That is the line: a scope check may refuse what is **unreadable**, never what is
  **untimely**.
  **The general shape:** a redundant check is free only while it agrees with the
  authoritative one. The day an order is pinned, every duplicate upstream of the pinned step
  is a wrong answer waiting for the right input — so when a spec pins an order, grep for the
  predicate at every site, not just the one the order names.

- ⭐⭐ **DELETING A SECOND REVOCATION AUTHORITY TURNS EVERY WRITE PATH THAT RELIED ON IT INTO A
  SILENT NO-OP. GREP FOR AN UNBIND WITH NO MARKER WRITE.**
  *2026-10-07, S-7 (post-`0.8.3.25`). Enforcement point:
  `entity_core.capability.revocation.write_revocation_marker` — one helper, four call sites —
  plus `tests/unit/test_s7_every_link.py` and the three inverted assertions in
  `tests/integration/test_role.py` / `test_identity_v32.py`.*
  S-7 deletes §5.1's storage-path check, so a path is an **index** and the marker set is the
  sole authority. **Four flows here revoked by unbinding a path and nothing else** — ROLE's
  `exclude` sweep, its selective unassign/re-derive revoke, its PR-2 rollback, and IDENTITY's
  PI-13 cascade. After the deletion each one revoked **nothing** and still answered `200`.
  ⭐ **`entity-core-go` found the same four in its own tree and routed the grep rather than the
  symptom** (`-06-g` §2.1): *"grep your role and identity revocation paths for an unbind with
  no marker write."* That sentence was worth more than the rows it came with, because the grep
  finds the instances no probe reaches — and three of our tests **asserted the old behaviour**,
  so a reader without it would have taken those green assertions as confirmation.
  **The general shape:** when a check is deleted because a better authority replaces it, every
  caller that was relying on the deleted check is now a no-op, and the no-ops are **silent** —
  they do not raise, they answer success. Enumerate the callers of the deleted predicate before
  deleting it, not after.

- ⭐⭐ **THE PATH-BINDING REVOCATION CHECK WAS DANGEROUS IN BOTH DIRECTIONS, AND THE SECOND ONE
  MADE EVERY RENEWAL A MASS REVOCATION.**
  *2026-10-07, S-7. Enforcement point:
  `tests/unit/test_s7_every_link.py::test_a_rebound_grant_path_does_not_revoke_the_old_chain`.*
  Landed §5.1 compared the root's hash against whatever `system/capability/grants/{pattern}`
  was bound to. Two consequences, and the famous one is the safer one:
  **unbound read as revoked**, so *"revocation is a tree operation: `put(path, null)`"* worked —
  and was **undone by binding the path again**;
  **rebound read as revoked**, so an ordinary **renewal**, which rebinds that path to a new
  token, revoked **every delegation through the old token** — silently, with no marker written
  and no caller having asked for a revocation anywhere.
  The second had no test, no log line and no code: it was a *consequence of the predicate*, and
  nothing in the system named it. **A predicate that answers a security question from a mutable
  index answers it about the index.**

- ⭐ **AN AUTHORIZATION VERDICT HAS TO REACH EVERY AUTHORIZER, AND "SELF-CERTIFYING" MEANS
  SKIPPING ALL FOUR DIMENSIONS RATHER THAN PASSING THE CHAIN STEP.**
  *2026-10-07, S-7 case (b). Enforcement point:
  `tests/unit/test_the_validator_found_what_units_could_not.py::test_case_b_bypasses_the_four_dimension_scope_check`,
  which counts **both** dimensions.*
  Case (b) is *"a granter of a link on the target's chain"* and *"needs no capability: it is
  self-certifying."* The `capability` such a revoke carries **is the target** — whose grant
  covers whatever it was delegated for, not `system/capability:revoke`. So
  `verify_request` authorized it and `check_handler_scope` refused it `403 capability_denied`
  immediately afterwards, which **from the wire is indistinguishable from not having built
  case (b) at all**.
  Two things to carry: the verdict must be **threaded** to every downstream authorizer (ours
  goes `VerificationResult.case_b_kind` → `HandlerContext`), and the bypass must reach the
  **resource** dimension too — a bypass that reaches only the handler dimension reads as
  working until a probe names a resource target.

- ⭐ **A FAIL-CLOSED CHECK PLACED ON A (PARENT, CHILD) PAIR NEVER EXAMINES THE LEAF, AND THE
  LEAF IS THE LINK A CALLER PRESENTS.**
  *2026-10-07, S-13. Enforcement point:
  `entity_core.capability.delegation.unreadable_caveat_container`, called **per link** before
  any signature work.*
  S-13's unknown-`delegation_caveats` whitelist was built inside `check_caveats`, which the
  chain walk calls as `check_caveats(parent, child, …)`. A **one-link chain has no pair at
  all**, so the whitelist never ran on it — and the unit test passed because it called the
  function directly with a pair it had constructed.
  **The distinction worth keeping: enforcing a known caveat is a parent→child question
  (`no_delegation`, `max_delegation_depth`, `max_delegation_ttl` all constrain what a parent
  permits below it), but READING the container is a property of one link on its own.** Two
  questions, two call sites. Any fail-closed readability check belongs in the per-link pass
  beside M3, not in the pairwise one.

- ⭐ **A DECLARATION THE DISPATCHER READS FROM THE TREE IS ONLY AS GOOD AS THE FUNCTION THAT
  WRITES THE ENTITY.**
  *2026-10-07, S-13's `constraint_keys`. Enforcement point:
  `tests/unit/test_the_validator_found_what_units_could_not.py::test_register_handlers_carries_every_system_handler_field`
  — a **census** comparing the type's field list against the writer's source, not a spot check.*
  S-13 has the dispatcher read `constraint_keys` from the **stored** `system/handler`, which is
  right (the manifest path is writable by anyone holding a capability on it). But
  `register_handlers` — the decomposition that seeds the compiled-in handlers — did not carry
  the new field, so **every built-in handler declared none** and every grant entry carrying
  `type_scope` or `max_results` was skipped at `system/query`. Four validator rows.
  **The symptom is the dangerous part: a *narrowing* that silently stops applying.** Nothing
  errors; a grant that was being honoured is simply skipped. And the next optional field added
  to `system/handler` is dropped the same way unless something compares the two lists — hence
  a census.

- ⭐ **`None` AND AN EMPTY SET ARE DIFFERENT ANSWERS WHEN THE QUESTION IS "WHAT DOES THIS
  HANDLER DECLARE", AND COLLAPSING THEM BREAKS ONE SIDE OR THE OTHER.**
  *2026-10-07, S-13. Enforcement point: a counting gate over `peer.py`'s
  `check_handler_scope` call sites, which found a fourth one on its first run.*
  `declared_constraint_keys=None` means *"the caller never resolved declarations"* and skips
  the test; `frozenset()` means *"this handler enforces none"* and makes every
  constraint-bearing grant entry unreadable there. Collapsing them either breaks every
  non-dispatch caller or **switches the check off at the dispatcher** — and the second is
  invisible, which is why the enforcement point is a count rather than a review. The fourth
  site it found was a one-line call among three multi-line ones: exactly what a human review
  of "the three places" walks past.

- ⭐ **A DIMENSION CAN BE TYPED CORRECTLY AT THE MATCHER AND RAW AT THE SUBSET CHECK, AND THEN
  THE MINT AND THE DISPATCH DISAGREE ABOUT THE SAME PAIR OF GRANTS.**
  *2026-10-05, post-`0.8.3.24`; found by `entity-core-go` by code read. Enforcement point:
  `capability.delegation.grant_subset`, with
  `tests/unit/test_handlers_dimension_canonicalizes_l4.py` driving all three shapes plus the
  id-scope controls.*
  §3.6 types `handlers` as path-scope, so §5.6's `pattern_covers` is
  `matches_pattern(canonicalize(inner, local), canonicalize(outer, local))` — **both operands**.
  §5.2's `matches_scope` did that here; `grant_subset` compared raw strings, and the exclude arm
  canonicalized the child side only. Two of the three shapes are fail-closed; one is **wider
  than the text** — `pattern_covers` returns true for a bare `*` parent *before any
  canonicalization*, so a parent scoped to **this** peer's handlers covered a child scoped to
  **another peer's**.
  ⭐ **go had the identical defect and reports no escalation, because its dispatch matches raw
  too** — two wrong answers that agree. **Here they did not cancel**, so the delegation gate and
  the dispatch gate disagreed about the same pair: §5.10's verdict split, live, inside one peer.
  **A consistency bug can be invisible at one seat and a live split at another, purely because
  the second seat fixed the other half first.** Partial correctness is the dangerous state, not
  the safe one.
  ⚠ **And no probe can see it**, because no cohort check mints a delegation and then dispatches
  under the minted token in the same check. The gate is local and has to be.
  **The frame is `local_peer_id` on every dimension in §5.6's pseudocode.** `resources` uses a
  per-granter frame here under §PR-8, which is a separate reading this repo holds and has
  routed; do not generalize the per-granter frame to `handlers`, and do not generalize the
  canonicalization to `operations` or `peers` — one dimension further is F40.

- ⭐⭐ **A DIMENSION THAT IS *MISSING* IS A FAIL-OPEN WHEREVER THE DIMENSION IS NOT
  CONSULTED — AND NO MATCHER-LEVEL TEST CAN SEE IT.**
  *2026-10-05, `0.8.3.24` G-2. Enforcement point:
  `tests/unit/test_grant_readable_0_8_3_24.py::TestTheFailOpenAtEverySite`.*
  `get_scope` turned a missing **or** ill-typed **or** `null` grant dimension into
  `CapabilityScope(include=[])`, silently. Where the dimension is consulted that empty scope
  fails closed and looks right; `resources` is consulted **only when the request names a
  resource**, so on a resource-less dispatch the missing dimension was *skipped* and the grant
  authorized the request. ⛔ **This was LIVE at `entity-core-go`** and is keystone's mechanism
  exactly. **Every test written about the resources matcher passes under the defect**, which is
  the whole reason §3.6 makes readability a **precondition on the grant** rather than an outcome
  of the matchers.
  ⚠ **py answered `403` on go's G-2 probe and still had the leniency.** The probe refused
  because that child's `handlers` did not match. *"The probe happened to hit a dimension we do
  match"* is a coincidence, not a property — and a 403 on the one input anybody drove is exactly
  what makes this class survive a cross-impl run. **When a sibling reports a fail-open you do
  not have, grep for the mechanism anyway; the verdict and the mechanism are different
  claims.**
  `grant_readable` is now the precondition at **five** sites — `check_permission`,
  `check_grant_covers`, `check_path_permission` (so every §6.3 listing), `find_matching_grant`,
  and `grant_subset`. A predicate wired at four of five is one the fifth site's callers bypass.
  ⭐ **It bit again, twice, in other dimensions, and is now a gate, not prose** (2026-12-07,
  core `-G`; SA-PY-151). `check_path_permission` never matched `peers`; query's
  `find_matching_grant` matched neither `peers` nor S-13's undeclared-key skip; substitute's
  consult selector read raw `grants`. Each was invisible to every behavioural row, because
  each row drove a dimension the site did match. **Enforcement point:**
  `tests/unit/test_every_grant_loop_reads_the_same_conjunction.py`: every function that calls
  `get_scope(<grant>, "operations")` decides from that grant, and must also iterate
  `readable_grants`, match `peers` and skip undeclared constraint keys, or carry a ledger entry
  saying why not. Mutation-checked: G1 removed fails it, naming the site.

- ⛔ **READABILITY IS PER GRANT *PAIR*. REFUSING THE WHOLE TOKEN IS FAIL-CLOSED AND STILL
  WRONG.**
  *2026-10-05, `0.8.3.24` G-5. Enforcement point:
  `TestG5PerPairAttenuation::test_a_readable_sibling_parent_still_covers_the_child`, both
  orderings.*
  §3.6: *"Each grant is judged alone: one unreadable grant does not void a readable sibling in
  the same token, at dispatch or as a delegation parent."* go had the stricter shape — its
  decoder rejected the **entire capability** on one ill-typed scope — and reports that a seat
  which keeps it fails `C-11`'s *"readable sibling still covers the child"* arm. So the
  predicate belongs **inside each loop, per grant**, never in a validation pass over the token.
  ⚠ **Assert both orderings.** A loop that aborted on the first unreadable parent passes
  *"a readable sibling covers the child"* when the readable one comes first.
  ⚠ **And never re-encode an unreadable grant** (go's item 3): once you mark rather than
  reject, any path that re-emits it publishes a well-formed grant the granter never signed.

- ⭐ **AN EXCLUDE CAN CARVE OUT NOTHING BECAUSE OF THE *FRAME*, AND NO EXCLUDE-SPECIFIC CHECK
  LOOKS THERE.**
  *2026-10-05, `0.8.3.24`, py-only. Enforcement point:
  `TestTheHandlersDimensionCanonicalizes`.*
  §5.2's `matches_scope` must **canonicalize both sides** for a path-scope; ours pattern-matched
  the raw strings. `handler_pattern` arrives peer-relative (`system/tree`), so an **absolute**
  `handlers` exclude — `/*/system/tree`, `/{local}/system/tree` — was compared against a bare
  pattern, did not match, and carved out **nothing**: a grant written to deny a handler
  authorized it.
  ⛔ **Nothing in the tree could have caught it.** `0.8.2.21`'s unmatchable-exclude rule does
  not reach an already-absolute pattern (`canonicalize` passes it through, so it is not the
  `NEVER_MATCH` sentinel), and **the exclude loop was present and correct the whole time** — it
  was being handed a value it could never match. This is the sixth instance of the
  carves-out-nothing class and the first where the defect is in the *frame*. **Add the frame to
  the list of places to look**, beside *"is there an exclude arm"* and *"does the sentinel
  reach it"*.
  ⚠ **The include side was wrong in the SAFE direction** (an absolute include matched nothing →
  narrower than written), which is why nothing failed and why only the exclude half is a
  security finding. A dimension can be half-broken in each direction at once.
  ⭐ **`matches_scope`'s `local_peer_id` is a required positional with no default**, per §6.3's
  `handler_pattern` lesson: an un-updated call site is a `TypeError`, not a silent fail-open.
  **And `resources` vs `handlers` disagreeing on one operand was the visible symptom for three
  days** — `tests/integration/test_tranche_a_l2_scope_cells.py` carried it as a note, *"same
  operand, opposite outcome"*. §3.6 makes both dimensions path-scope, so **two path-scope
  dimensions disagreeing about one operand is never semantic — it is a frame or a call site.**

- **AT MINT, READABILITY RUNS BEFORE THE SUBSET BOUND, AND THE CODE PRECEDENCE IS NORMATIVE.**
  *2026-10-05, `0.8.3.24` P-2. Enforcement point: `TestP2TheMintSideGate`.*
  §3.6 item 1: `configure`, `request` and `delegate` refuse an unreadable grant
  `400 invalid_request`, **before** the bound, *"so `403 scope_exceeds_authority` is reserved
  for real excess"* — an unreadable grant is trivially not a subset of anything, so a seat that
  bounds first tells a caller *"write less"* when the answer is *"write it correctly"*.
  ⛔ **`configure` had no readability check at all**, here or at go, and keystone's §5 found all
  five of their peers storing ill-typed grants. The cost is specific: a policy entry is
  consulted at **every** authenticate-response (§6.9a.2), so an unreadable grant written there
  **silently bounds the authority of every connection that matches the pattern**, and nothing on
  the wire says so.
  The precedence: `unsupported_key_type` **only** when an unreadable `peers` *value* is the sole
  cause; any other defect present → `invalid_request`. A `peers` **shape** defect (not a map, a
  non-array `include`) is "any other defect" — only a *value* that fails the peer-id test is the
  key-type fact §1.5 gives a code to.

- ⭐ **THE `peers` EXCLUDE FAIL-OPEN CLOSED STRUCTURALLY, AND THE TRI-STATE WAS THE BUG.**
  *2026-10-02, `0.8.3.21`.*
  Every `peers` defect ruled since `0.8.2.29` came from one permission: §1.5 used to admit a
  **second spelling** of an Ed25519 identity (its SHA-256 form). A hash-form spelling cannot be
  turned back into the key, so every comparison against it needed a key lookup — and a lookup
  that can fail needs a disposition **per position**, which is where the asymmetry lived: an
  unresolvable `include` was dropped, an unresolvable `exclude` refused the grant. ⚠ **That
  asymmetry IS the fail-open:** a non-canonical `exclude:[Y]` that could not be resolved carved
  out *nothing*, so Y was admitted by a grant written to deny it.
  `.21` deletes the permission, and with it all four canonicalization rules. What replaces them
  is **two predicates and byte equality**:
  - `peers_scope_readable(scope)` — a value that is neither `*` nor a peer-id makes the grant
    satisfy **no** dispatch, **either position**. One disposition, fails closed in both.
  - `is_canonical_peer_id(target)` — a comparand that is not a peer-id satisfies **no** grant.
  **Do not reintroduce a tri-state.** go's note is right and worth keeping: *"the exclude
  fail-open closes STRUCTURALLY under `.21`, not via a tri-state — there is no 'unresolvable
  exclude admits the peer' path left."*
  ⚠ **The target predicate is not redundant with the handshake refusal**, and §5.2 says why: on
  §1.4's internal-dispatch class the target comes from a URI **a handler built**, which nothing
  received and nothing validated. The handshake gate cannot see that target.
  ⚠ **py's entire v7.65 §6 apparatus had NO production callers** — `canonicalize_peer_id`, a
  `peer_canon` module with a `pending-canonicalization` state, lazy rewrite on first contact.
  Only tests reached it, so the rule it carried was already dead code asserting itself. Deleted,
  with an explicit tombstone in `crypto/identity.py` and a test that the import no longer
  resolves — because *"we didn't add it back"* is what a later convenience helper erases.
  **Enforcement point:** `grant_allows_peer` runs both predicates **before** the matcher, and
  `tests/unit/test_v7_65_peer_canonicalization.py` asserts the deleted surface absent.

- **AN AUTHORING GATE AND AN EVALUATION GATE ARE BOTH REQUIRED, AND THEY ANSWER DIFFERENT
  PEOPLE.** *2026-10-02, `0.8.3.21` mint-side `peers`.*
  The evaluation half (`peers_scope_readable`) is **mandatory**: a received capability is
  signed, so a verifier meets values no local gate ever saw, and it is the half that closes the
  fail-open. But a mint is *"the only moment the granter can be told"* — refused there, the
  operator learns the handle they pasted is not a peer-id; minted and refused later, they hold a
  signed token that silently authorizes nothing, and from the granter's side that is
  indistinguishable from a working one.
  Same two-layer shape as `_reject_unmatchable_scope` (§5.4 NEVER_MATCH) directly beside it,
  for the same reason. ⚠ **Different code, though:** `unsupported_key_type`, not `invalid_path`
  — a non-canonical peer-id is a key-type fact (§1.5 pins the code, §4.7 step 7 the order) and
  the caller's remedy is a different identity string, not a different path.

- **`/*/interior` IS AN EXCLUDE THAT CANNOT FIRE ON `handlers`, AND WORKS ON `resources` — the
  dimension's VALUE SHAPE decides it.** *2026-10-02, Tranche A `L2-HAN-GX-Sinterior`.*
  `matches_pattern`'s `/*/` arm requires a leading `/` on the **value**. A real
  `handler_pattern` is `system/tree`, not `/{peer}/system/tree`. So a granter writing
  `exclude: ["/*/system/tree"]` for *not the tree handler, in any namespace* gets an exclusion
  that **never fires** — and `canonicalize` passes an already-absolute pattern through, so it is
  **not** the `NEVER_MATCH` sentinel either and `0.8.2.21`'s unmatchable-exclude rule does not
  reach it. The same operand on `resources` fires correctly, because resource paths really are
  absolute after §5.5.
  **Tagged unsure and routed, not decided** — it may be exactly what §5.4 intends, since
  `handlers` values are patterns rather than addresses. But it is `0.8.2.21`'s fail-open *shape*
  one dimension over, and that is worth a ruling rather than a local call.
  **Enforcement point:** driven as a cell either way —
  `tests/integration/test_tranche_a_l2_scope_cells.py`.

- **BARE `*` IS PEER-SCOPED ON A PATH DIMENSION AND UNIVERSAL ON AN ID DIMENSION.**
  *2026-10-02, Tranche A.* `resources: {include: ["*"]}` canonicalizes to `/{local}/*` — it does
  **not** reach a foreign namespace. `operations: {include: ["*"]}` matches any value.
  A peer that used one matcher for all three dimensions passes most cells and fails exactly
  here, in the escalating direction: reading `*` as universal on `resources` authorizes another
  peer's namespace, which is the §1.4 address-gate violation.
  Same split, other direction: `/*/get` on `operations` is a **literal string** — §5.2 says *"an
  id dimension canonicalized is a conformance defect"* — so it matches only an operation
  literally so named, while `/*/data/file` on `resources` is a real peer-wildcard.
  **Enforcement point:** `TestTheTwoDimensionKindsDoNotConverge`, which asserts the CONTRAST
  rather than each cell, because the cells pass individually under a single-matcher peer.

- **A guard is scoped by its CALL GRAPH, not by where it sits — and a comment describing the
  call graph as a design decision is what stops anyone reading it.** *Candidate, 2026-09-14 —
  0.8.2.24 N2 at four sites.* `NEVER_MATCH` is a §5.4 **path**-canonicalization sentinel, and
  it sat in `matches_scope` — which **is** the path-scope matcher, correctly, since 0.8.2.16
  split `matches_id_scope` out *"so that which matcher a dimension uses is visible at the call
  site."* The guard was in the right place. **Four call sites handed it an id-scope value**:
  subscription's and substitute's `operations`, and both of query's `type_scope`. So an
  `operations` exclude of `*/apply` — an ordinary literal the id matcher would ignore, an
  escaping path to the canonicalizer — **denied every operation**.
  **The tell was a true sentence.** The comment over the guard read *"reached by every dimension
  of every grant, so this is the widest of the three arms."* False as a design statement and
  **true as a description of the call graph**, so it read as a considered scoping decision by
  someone who had thought about it. *A comment that is accidentally true is worse than one that
  is wrong, because nothing about it invites a check.*
  **And two of the four sites carried the citation that refutes them.** `query.py`'s own comment
  says *"type_scope is an id-scope"* directly above a path-matcher call, and `EXTENSION-QUERY`
  §5.2 names the arm outright — *"the same function that evaluates `id-scope` include/exclude
  patterns for operations and peers dimensions."* Not a reading; a citation four call sites did
  not follow. Landing it broke **nothing among 4314** — the SA-PY-54 signal — because nobody
  writes `*/apply` by accident, so the defect was reachable only by asking.
  **The check:** when a matcher is split by type, the enforcement is a census of **who calls
  which**, not the split itself. Enforcement point:
  `test_never_match_is_path_scope_only_n2.py::TestNoIdScopeDimensionReachesThePathMatcher` —
  **and its first mutation run corrected its author (sixth instance).** The census keys on the
  *argument's text* carrying an id-scope token, so it caught `matches_scope(grant.operations, …)`
  and was **blind** to a site that binds the value to a local named `scope` first. That is AP-21's
  own shape — a gate whose search key is part of what the defect removes — firing inside a gate
  written to apply AP-21. Remedy is a **module ledger** (a module whose every scope match is
  id-scope must not reference the path matcher *at all*), not a better regex.

- **Fix the class at the HANDLER, because a census keyed on "reads the field" cannot reach a
  site that ignores it.** *Candidate, 2026-09-14 — 0.8.2.24 N6, and my own test row caught the
  error.* N6 separates the two empties: an absent `resource` takes the operation's own
  absent-case behaviour, a `resource` **present** whose effective list is empty is `400
  path_required`. The distinction was already carried — the dispatcher sets `resource_targets`
  to `None` when absent and to a list when present — and every consumer wrote
  `if ctx.resource_targets:`, where `None` and `[]` are both falsy. *A truthiness test on an
  `Optional[list]` is the `min(binding.ttl, local_max)` shape: a construct with no arm for one
  of the cases is a ruling, not a null check.*
  **The placement is the finding.** I guarded the three tree operations that *read*
  `ctx.resource_targets` — `get`, `put`, `extract`. **Five of the eight do not read it at all**:
  `snapshot`, `diff`, `merge`, `create`, `destroy` take their path from `params`
  unconditionally. SA-PY-59's class on the most-dispatched handler in the peer — and the
  params-only operations are exactly where serving the absent-case behaviour is **widest**:
  `snapshot`'s default prefix is `""`, the whole tree, and `snapshot` is the row
  `EXTENSION-TREE` §8.4 **exempts** from the path-level check. Predicted 400, measured 200, and
  the prediction being wrong is the finding. The guard is now at the tree handler's **entry**:
  thirteen operations covered, and one added later inherits it without knowing it exists.
  **Second correction in the same pass, recorded because it read as a regression and was not:**
  the `put` teeth row sent `{type, data}` and got a 400. The **fixture** was wrong — 0.8.2.11
  §6.3 makes `put` a receipt path, so the submitter authors the hash (SA-PY-41). *"N6 broke
  put"* was this repo's own conformance working. **When a new guard reddens a row, check whether
  the row was ever conformant before blaming the guard.**

- **A convenience WRAPPER that fixes a spec argument is a policy decision with no call site to
  review it — and the corpus writing that argument as a LITERAL is the tell you are about to
  lose it.** ***RATIFIED 2026-09-13*** *— third construct of the "a default argument is a wire
  decision with no call site" law (after the `=` default and the status-named constructor), with
  an **authorization frame** as the constant and a method as the hiding place. `SA-PY-58`.*
  §6.3's `check_path_permission` filters the caller's grants by `handler_pattern` **before** their
  `resources` scope is read, so a grant scoped to another handler is discarded unread. **Four
  extensions write that argument as a literal at the call site and they do not write the same
  one** — `"system/tree"` at SUBSCRIPTION §2.3, HISTORY §4.2 and COMPUTE §7.2; `"system/query"` at
  QUERY §5.2 step 6b. `HandlerContext.check_caller_permission` supplied `self.handler_pattern` —
  *the handler currently dispatching* — and offered no override, so the argument was right only
  where the dispatching handler happened to be the one the corpus names.
  **The wrapper IS the mechanism, and that is the reusable half.** §7.2's Phase 2b, written as a
  direct `check_path_permission(...)` call, **kept its literal**. Every site that went through the
  wrapper lost one. So the discriminator is not care and not review — it is whether the call site
  had a slot to write the value into. **Grep for a wrapper that drops a parameter the spec varies;
  it converts a per-site decision into a global one silently, and a global one is what nobody
  re-reads.** Measured: a caller holding §2.3's own described shape (`{system/subscription:
  subscribe}` + `{system/tree: get}` — separately scoped, which is the only reading under which
  §2.3's argument *"a caller may legitimately hold `subscribe` without `get`"* has content) was
  refused; history refused the same; and compute, which omitted the argument rather than defaulting
  it, was **wider** than the corpus, because `None` disables filtering entirely.
  **Two things no local method could see.** `HandlerContext.handler_pattern` defaults to `None`,
  and every in-process fixture in this tree leaves it there — so **every existing row ran with the
  filter disabled**, the one configuration in which the wrong frame and the right frame agree. And
  the class written for this very rule three commits earlier (`SA-PY-56`) mints
  `handlers: {"include": ["*"]}` in every row, blind for a second, independent reason. *A fixture
  is a claim about what production supplies, and these two claimed nothing.*
  **And the frame runs UPSTREAM of every dimension, which is why it was mis-diagnosed rather than
  missed.** A peer with a perfect matcher and the wrong frame answers DENY with **no dimension to
  attribute it to** — so `entity-core-go`, reading py's 403/403 from outside, offered two candidate
  causes and both were dimension-level, because a 403 is all the wire shows. They routed it to arch
  as a §2.3 *pattern-subject* question. **It was this argument, and §2.3 already names it.**
  Enforcement point: `tests/integration/test_handler_frame_of_the_6_3_check.py` — the argument in
  isolation, all three behavioural sites at the spec-shaped cap with teeth, the compute widening,
  and **both non-discriminators kept and labelled** (the wildcard cap, the absent frame). Three
  mutations, three correct predictions, one row each.

- **A cell table measures a MATCHER; it does not measure whether the matcher is REACHED — and the
  handler that takes its path from `params` is reached by nothing.** *Candidate, 2026-09-13 —
  `SA-PY-59`, found auditing the cohort's nine narrow-cap arms against this tree.*
  `system/revision` has nineteen handler operations. This peer authorized **eight**;
  `entity-core-go` authorizes sixteen. The module reads `ctx.resource_targets` **zero times** —
  every prefix comes from `params.prefix` — and §5.2's resource arm is conditioned on
  `resource_target is not null`, so **a caller that simply omits the `resource` field reaches the
  handler with nothing having looked at a path.** `check_path_permission` on the params prefix is
  then the only authorization there is, and eleven operations did not call it. `diff` returns every
  changed **path and content hash** between two versions of any prefix: the same disclosure as the
  `snapshot` + `diff`-against-empty composition the whole `H1` sweep exists for, through a handler
  that sweep does not touch, and **without needing an exclude at all**.
  **Why every instrument in the cohort is blind to it.** keystone's scope-cell table enumerates
  `(layer, dimension, polarity, operand)` — the cells of a matcher. A peer can be **146/146 green**
  and never call the matcher. The nine narrow-cap arms all drive `system/tree`, `system/query` and
  `system/subscription`; **no check anywhere drives a revision operation under a cap that does not
  already cover the prefix**, which is go's own *"every category drives the broad connection cap"*
  headline, unextended to the handler where it bites hardest. And locally: ~90 revision tests, every
  one minting a permissive capability, so landing eight gates reddened **nothing among 4638**.
  **The check, and it is a grep not a doctrine:** for every handler, ask *where does the path come
  from* — `resource.targets[0]` or `params`. V7 already answers it for the tree handler and this
  repo already carries the invariant; what it does not say is that the answer must be **re-derived
  per handler**, and the ones that take it from params are exactly the ones §5.2 cannot cover. Then
  count the operations that authorize against the operations that exist: *eight of nineteen* is a
  number no one had because no one had asked for the ratio.
  **And the residual is a cohort finding, not a py one.** At 16/19 we match go exactly, and the
  three neither seat checks are **the same three** — `find-ancestor`, `config`, `merge-config`, two
  of them **writes** to a prefix's revision configuration, and `merge-config` decides which side
  wins a merge, hence the merged bytes, hence the version root. Neither seat has a sentence to point
  at: `EXTENSION-REVISION` never enumerates which operations are path-authorized. **Two ground-up
  seats converging is evidence about implementers**, so it is routed rather than closed — refusing
  where go accepts manufactures the divergence out of a gap. Enforcement point:
  `tests/integration/test_revision_unchecked_operations.py`, including a **structural** row pinning
  that the module still reads no resource field, and a class asserting the three residual ops at
  **today's** answer with the retirement condition in the message.

- **A predicate's subject SHAPE is chosen by the CALL SITE, so fixing a matcher at one site says
  nothing about the same matcher at another — and the prose is what stops you looking.**
  *Candidate, 2026-09-12 — `SA-PY-56`, the `G-4` pattern arm at the site all three seats skipped.*
  0.8.2.21 gave §5.2's `check_resource_scope` a pattern arm (`patterns_overlap` / `is_covered_by`)
  because a **pattern** target spanning a grant `exclude` was re-spellable past it. go landed it at
  `CheckResourceScope`; we landed it at `check_resource_scope`. **Neither seat landed it at
  `check_path_permission`**, and both had the same reason available in the text: §6.3 describes its
  subject as *"the path this handler is ABOUT TO TOUCH"*, which reads as concrete **by
  construction**, so the arm looks inapplicable rather than missing.
  **The corpus itself supplies the pattern.** `EXTENSION-SUBSCRIPTION` §2.3 requires, verbatim,
  `check_path_permission("get", resource_path, …)` when `include_payload` is set — and a
  subscription's resource **is a pattern** (§3.1). The exclude loop then evaluates
  `matches_pattern(concrete_exclude, pattern_string)`, an exact-string comparison no concrete path
  can satisfy. Measured: a grant reading *"everything under data except `data/secret`"* was
  **accepted** for a payload subscription on `data/*`, and delivery re-checks nothing — so the
  excluded entity's **body** is pushed on every write to it, for the life of the subscription. A
  push channel carrying bodies, which is strictly worse than the read leak above it.
  **This is the SA-PY-12 law (*a matcher gains a call site, the rejection rule gains it in the
  same commit*) inverted:** there a matcher moved and its validator did not follow; here the
  matcher never moved and a **caller with a different value shape** was added to it by a *different
  specification*. Nothing in §6.3 changed, nothing in §5.2's ruling names §6.3, and no grep for
  either identifier crosses the two documents.
  **The check:** when a rule is fixed at one matcher, `grep` every **call site** of that matcher
  and ask *what SHAPE of value does this one supply* — concrete or pattern, caller-authored or
  derived — rather than whether the site exists. A site that supplies a shape the fixed site never
  sees has not been fixed; it has been counted. And the fix itself needed no invention, which is
  the tell that it was owed: §5.2's arm with `caller_exclude = []` reduces to *overlap → DENY*.
  **And the cohort's vector cannot see it, for the standing reason.** go's
  `include_payload_unauthorized` mints a subscribe-only cap with **no** `system/tree` grant —
  the *neither* arm; the *both* arm is the other one everyone writes. The discriminator is where
  include and exclude **disagree**, and it belongs to both arms at once. That row is kept in our
  class and **labelled as the non-discriminator**, mutation-confirmed: removing the pattern arm
  leaves it green.

- **A predicate anchored at the START of a string stops holding the moment someone concatenates a
  prefix onto it — so the unit to validate is what the CALLER wrote, not what you built from it.**
  *Candidate, 2026-09-11, landing 0.8.2.21's `H3`.* `canonicalize` decides `NEVER_MATCH` on a
  leading `./` / `../` / `*/`. The first draft of the params-path guard validated the **joined**
  path (`full_prefix + entry`), which is the form that reaches the tree and therefore looks like
  the right unit — and `paths: ["../escape"]` still answered **200**, because concatenation had
  moved the reserved prefix into the interior where nothing looks for it.
  **Two things to carry.** The caller's entry is the unit because it is the thing the caller
  authored and the thing the rule is written about; the joined path is *derived*, and validating a
  derived value tests your derivation rather than their input. And **when a validator's predicate
  is positional, every caller that transforms the value before validating has silently opted out**
  — grep for concatenation on the path between a caller-supplied path and its validator.
  *Same pass, the mirror error: the guard also ran `validate_absolute_path` on the canonical form,
  whose peer_id-segment check is only the CALLER's claim when the caller wrote an absolute path.
  For a peer-relative path `canonicalize` prepends OUR id, so the check tested this peer's own
  identity and reddened 34 unrelated rows. **A validator applied to a value you supplied half of
  is not validating input.***

- **A safety property that rests on *nothing happens to match it* is not a property — and the
  ARGUMENT for it is what stops anyone re-checking.** ***RATIFIED 2026-09-11*** *— second shape of
  R-27 clause 4's law (*write down the strongest reason you know, not the one that convinced
  you*), with the reason not merely weak but **withdrawn by the ruling that arrived next**.*
  Before 0.8.2.20 our `canonicalize` passed a reserved (`./`, `../`) or ambiguous (`*/`) string
  through unchanged, and the docstring argued it: *a non-absolute string matches no canonical
  `/{peer_id}/...` target, so a malformed grant pattern is fail-closed by construction.* **That
  sentence is true of every input anyone named, and it is exactly what §5.4 now refuses to rest
  on** — `matches_pattern` returns True for a bare `"*"` operand, one recursion step through the
  `/*/` arm can produce one, and the ruling says in terms that *"safety MUST NOT rest on a value
  merely looking unmatchable."* The remedy is a **named sentinel** (`NEVER_MATCH`) whose refusal
  is a matcher rule stated FIRST, so the arm ordering is the property rather than the string
  shape. Behaviour barely moved; what moved is that the next person to add a matcher arm cannot
  silently delete the guarantee.
  **Why this shape is worse than a weak reason:** a weak reason is inert until a refactor. An
  argument of the form *nothing can reach this* is **load-bearing** and reads as a proof — it is
  the sentence that makes a reviewer stop, and it cannot be falsified by any test, because a
  test can only sample the inputs the author already thought of.
  **Two findings fell out of wiring it, and both were reachable only from a new call site.**
  §5.2's G6 rule (*consume `validate_absolute_path`'s verdict and fail closed*) put that
  predicate on an authorization path for the first time — and (1) a **peer-wildcard** grant
  (`/*/*`) strips the first segment whatever it is, so a target rooted at a non-peer segment was
  **covered**, which the sentinel alone does not close; (2) `is_peer_id` compared `!= 46` where
  §5.4 says `< 46` and calls 46 a **minimum**. The two forms agree on every peer this cohort has
  minted; they disagree on a longer algorithm, where the equality form misclassifies a foreign
  absolute path as peer-relative and `EntityTree.normalize_uri` re-roots it under **our own**
  namespace. **Putting an existing predicate on a new path is a census of that predicate** — the
  new call site is what tells you the old one was wrong, and a 48-character fixture peer id
  refusing was the whole signal. Enforcement point:
  `tests/integration/test_canonicalize_total_never_match_r11.py` — the arm-ordering row
  (`matches_pattern("*", NEVER_MATCH)`), the G6 row driven at the ONE configuration that
  separates it from the sentinel, its one-dimension-apart teeth control, and the minimum-not-
  equality rows. Four mutations, four correct predictions.
  *And `entity-core-go` diverges here: their `validConcreteTarget` checks the leading slash and
  the path characters and **not** the peer_id segment — the one clause that bites against a
  `/*/*` grant. Routed.*

- **Cohort AGREEMENT is evidence about the reading implementers reach, not about the text —
  and it is the most convincing green there is.** ***RATIFIED 2026-09-10*** *— the CE-1 law
  (*"unruled" is a claim about the corpus, and three peers disagreeing is evidence about three
  peers*) in **mirror image**, which is what ratifies it: there, measured **divergence** falsely
  said the corpus had a gap; here, measured **convergence** falsely said the code was right.
  Cost: a confused-deputy bypass live in all three ground-up peers, and in ours for the life of
  PD-2.*
  §1.4's 0.8.2.17 wording said a target-minted credential's *"own four dimensions authorize the
  sub-dispatch"* while exempting only the handler's `peers` scope **by name**. **All three
  ground-up implementations resolved that ambiguity as a bypass of the whole grant**, two of them
  with design prose defending it — ours is in this file's own history. Because the credential
  arrives as a caller-supplied parameter and capabilities travel in `included` maps, a caller
  holding a copy of any `target -> P` capability could steer **any** handler on P past its own
  grant. The caller cannot wield it itself, the leaf `grantee` being P: the confused deputy, with
  the ceiling §1.4 names removed by name.
  **What could not see it, and this is the whole entry.** A 1616-check cohort validator, a
  358-vector cross-bless, and three green suites — all agreeing, all agreeing *because* they
  agreed. `dispatch_outbound_reentry` (credential + covering grant → allow) and
  `dispatch_outbound_ambient_refused` (no credential → refuse) read as the two arms and **are the
  two vectors a bypassing peer passes**. It was found by `entity-core-keystone` auditing **its
  own ruling** — their standing rule being *the exculpation most likely to be wrong is the one we
  wrote, because nothing routes it back for review.*
  **The three checks, in the order they are cheap:**
  1. **When a rule COMPOSES two authorities, the discriminating vector is the one where they
     DISAGREE** — a valid credential presented to a handler whose grant does not cover the
     request. Neither arm's author writes it, because it belongs to both at once: the
     `EXTENSION-TREE` Appendix A row-ordering law with **authorities** as the subject rather than
     error rows. *"Both agree → allow"* and *"neither → refuse"* are the two vectors that cannot
     discriminate a compose from a bypass, and they are the two everyone writes.
  2. **Structure the fix so the wrong shape needs a new statement, not a flipped operator.** The
     credential path must produce a **bit**, never a verdict: `_presented_credential_relaxes_peers`
     returns `bool` and the gate reads it as `relax_peers`. Reintroducing F67 now requires *adding
     an early return*. A predicate named for what it authorizes is an invitation to return early
     from it — the rename was load-bearing, not cosmetic.
  3. **A negative security test can PASS for the wrong reason.** `403` is the expected outcome, so
     a row refused upstream of the gate is indistinguishable from one with teeth. Pair every
     refusal row with a **502 control differing in exactly one dimension**, and verify the row
     REACHES the gate by running the restore-the-bypass mutation. Measured here: the mutation
     reddens 5 rows and leaves **all 16 pre-existing rows green** — which is the entry restated as
     a number.
  **And the corollary that cost the second half of the session: removing a short-circuit
  ACTIVATES every latent defect it was hiding downstream.** ***Second instance*** of *"adding a
  check that should always have run is a behaviour change; budget for the second finding"*, with
  the arrow reversed. The continuation advance passed the B-rooted credential as **both** the gate
  and the presented credential — inert while the presented arm returned early, because the
  credential was then only ever read in the target's frame. Composing the gate made it fatal:
  §1.4 evaluates the handler's grant in the **local** frame, and a B-rooted credential's resource
  patterns are authored in B's namespace, so as a local grant they can never match a target naming
  B. `convergence.rexec_delivered` FAIL against a **4382-green** tree. **A duplicated argument that
  is provably harmless is harmless *because of* something — find out what, before you remove it.**
  **Two smaller things earned here, both about how the diagnosis was reached:**
  - **Adjacency in a concurrent log is not causation.** The `relax_peers=True` line and the `403`
    line sat 17 lines apart and named **different** dispatches — 16-way concurrent reentry. Pairing
    them yields a confident wrong diagnosis. Bisect (restore the bypass → PASS → the regression is
    yours and it is in this diff), then trace the value with an instrumented run; do not read a
    concurrent log as a sequence.
  - **A refusal that names the wrong dimension is the only artifact a cross-impl debugger has.**
    Ours said *"Dimension 4"* unconditionally while `check_handler_scope` covers 1, 2 **and** 4 —
    so it was wrong in exactly the case where a credential relaxed 4, i.e. the one case where 4
    cannot be the reason.
  Enforcement points: `tests/integration/test_outbound_sub_dispatch_authorization_pd2.py`
  (`TestTheConfusedDeputy` — the discriminator, its one-dimension-apart control, Dimensions 1 and
  3 separately, the no-grant row, and the cross-entry row that fails a fix which relaxes by
  widening the *search* instead of skipping one dimension inside `§5.2`'s single-entry loop) and
  `test_continuation_handler.py::TestTheCrossPeerAdvanceGatesOnTheHandlerGrant`, whose rows are
  **source** rows and say so — every continuation cross-peer test here drives a stub dispatcher,
  so no local run can see that seam. Four mutations on the gate, four correct predictions.

- **A rule can be CORRECT and UNREACHABLE, fail-closed by an absence — and the absence is what a
  later seat wires up as an improvement.** *Candidate, 2026-09-10, landing §1.4's multi-granter
  root rule (E3/F66).* 0.8.2.19: a K-of-N root satisfies the root-granter check *"only when the
  target peer's identity is the multi-granter itself; a root whose signer set merely includes the
  target does not."* We accepted the signer-set form — not by oversight:
  `verify_capability_chain`'s M6 asks *"is the local peer among the root's signers"*, correct for
  its own job, and this gate calls it with the frame set to `target_peer`, so M6 answered *"is the
  **target** among the signers"* and a group credential relaxed Dimension 4 on one constituent's
  say-so. Fixed at the **gate**, not in M6 — tightening M6 refuses every legitimate *local*
  multi-sig root. **Two rules disagreeing on purpose, and the frame is what makes them disagree.**
  **Then the mutation reddened nothing.** Traced rather than patched (the standing law): the gate
  passes no `find_signature_by_signer`, so the chain walk refuses **every** multi-sig root one
  layer earlier — including one where the target genuinely IS the multi-granter. So the rule was
  right and inert.
  **What this adds to the mutation-reddens-nothing law, which had two remedies and now has a
  third.** It is neither *redundancy* (delete the arm) nor *your fixture is not discriminating*
  (both paths live) — the second path is **strictly broader** and refuses by **accident**, and the
  accident is an absent argument that reads as an oversight. Deleting the rule leaves a
  fail-closed property resting on nothing; keeping it silently is a rule nobody can test. **The
  remedy is a third artifact: a REACHABILITY row** that asserts the mechanism keeping the rule
  inert, so the day someone wires the finder in, the row goes red and points at the rule that has
  just become live — instead of the over-acceptance returning with nothing watching it. Enforcement
  point: `TestTheMultiGranterRootIsFailClosed::test_the_rule_is_unreachable_today_and_this_is_why`,
  beside a row driven at the configuration that isolates the rule (chain verification forced to
  succeed), which is the fixture the first draft got wrong.

- **A capability whose "operations" column is a bare tree-write is an unenforceable gate — and
  the missing operation shows up first as a check nobody can construct.** ***RATIFIED 2026-08-19,
  and the census it prescribes closed the whole table on 2026-08-20*** *— core-go ran step 2 over
  all seven §5 rows and found exactly the one row we had filed and no fourth, which is what turns a
  finding into a bounded class. Arch landed the invariant that keeps it closed:* **a new row is not
  landable without naming the operation the check runs at.**
  *Filed as a candidate 2026-08-19, implementing `EXTENSION-REGISTRY` §4.3.* We and core-go both routed *"read-at-resolution has no
  instrument"* as a **harness** gap. It was not: `system/capability/registry-configure` was
  declared as a bare tree-write against `system/registry/resolver-config`, so there was no
  operation for a client to drive, **no site for the write-time MUST to bind to**, and nowhere for
  an operator's override to live. A configuration surface with no defined write operation cannot
  be validated, cannot be rebound, and cannot be conformance-driven at all — three symptoms, one
  cause, and the ruling that fixed all three (§4.3's `set-resolver-config`/`get-resolver-config`)
  was invisible from any of them taken alone.
  **The checks:**
  1. **When a check cannot be constructed, ask which operation is missing before concluding the
     instrument is limited.** *"What would a conformance client call?"* is the question; *"the
     harness can't hold one process across a config rebind"* is the wrong answer to it.
  2. **Census the capability table.** A raw write cannot refuse selectively, cannot carry a
     qualifier, and cannot be told apart from any other write to the same entity — so a cap gating
     one is a name with no enforcement point. Running that census on the table arch had just
     edited found the **third instance in one table**: `registry-pin` still reads *"tree-edit
     `resolver-config.pinned_bindings`"*, and §4.3's new operation writes that field under a
     **different** capability. Filed as SA-PY-24 — a pin short-circuits §4.1 step 1, so the
     capability that got merged away is the one that outranks the control §4.3 exists to enforce.
  3. **A new operation is a new authorization surface: diff it against the capability table in the
     same commit**, field by field. The escalation here is not in the operation's own semantics —
     it is in which fields of a whole-entity write the gate was ever meant to cover.
  **SA-PY-24 ruled in our shape at v1.19 (§4.3's pin-delta `[MUST]`), and the deferral is the part
  that generalizes `[2026-08-20]`.** The filing pinned the gap as *behaviour* and **implemented no
  local fix** — inventing the delta check would have refused a client core-go accepted,
  manufacturing a cross-impl divergence out of a spec gap. That call held for exactly one day and
  the ruling arrived; the row that demonstrated the escalation (one peer, one config: a bare name
  is `chain_exhausted` and the pinned name resolves anyway) survived into the gate class unchanged,
  because it is *why the gate exists*, not *why the gate was missing*.
  **What the ruling did NOT settle is the sharper half: a ruled behaviour can still have an unruled
  encoding, and that alone can hold a conformance row off the wire.** §4.3 fixes *when* pin
  authority is required; §5 names `registry-pin` **descriptively** and fixes no way for a capability
  to *express* it. So each seat invents one (we and go both use an operation-axis discriminator,
  `pin-bindings`) — and `REG-DISPATCH-CONFIG-REFUSED-1` row 8 **cannot go on the wire**, because a
  shared harness minting one seat's encoding answers `403 not_entitled` to a **conformant** peer
  that checks another. That is a false red manufactured by the vector, the mirror of the
  deceptive-green trap, and it is the same law as *"a wire check must not discriminate on an unruled
  or divergent semantic"* with the **capability encoding** as the unruled thing.
  **And matching a sibling's encoding is not converging — say which it is.** We match core-go byte
  for byte here on purpose; that is two seats not making the vector worse while a ruling is pending,
  and recording it as convergence would manufacture exactly the *"cohort-consistent, not
  independent"* overclaim `AGENTS-STANDARD` forbids. Routed by go as spec-issue `2026-08-20-a`; we
  concur rather than filing a duplicate, and add nothing to the wire until it rules.
  ***RULED next day as R-27*** *(arch `08841d8`) — and the deferral is the half worth keeping.*
  **The forward half of a deferral rule actually executed**, which almost never gets recorded: the
  wire row was held for a **stated retirement condition** (*the discriminator is ruled AND every
  conformant impl agrees*), the condition was discharged, and go landed row 8 one cycle later
  (`2e8b9f8`) minting both caps in the ruled encoding. **A deferral without a retirement condition is
  just an omission with better prose** — this one had one, in writing, and it is why nobody had to
  re-litigate whether the row was ever coming.
  **Two corrections from the ruling, both about the reasoning and neither about the code.** Arch
  derives the operation axis from **V7** — a grant scopes on path-scope and id-scope only and the
  path axis is *explicitly non-portable*, so the operation name is the **sole portable
  discriminator**, true regardless of this entity's shape. Ours was narrower (*a resource split
  discriminates nothing **here***) and would not have generalized. And arch cites the three seats'
  independent agreement **last, labelled as corroboration** (L18), with the operative test written
  out: *if all three had chosen a resource path, would the argument change?* **That is the shape to
  copy when you are the one agreeing** — unanimous agreement on a wrong reason is the failure mode
  that looks most like validation.
  Enforcement point: `test_registry_name_privacy.py::TestSetResolverConfigPinDeltaRequiresPinCap` —
  eleven in-tree rows with teeth, including the **removal** row (§5 says *"add **or remove**"*, and a
  check written as *"does the submitted config carry pins"* passes every other row while letting the
  weaker grant delete the operator's pins) and the **unmodelled-key** row, which is the fail-open
  `entity-core-rust` found in `entity-core-go` (`f44ed4d`): a typed-struct decode drops a §4.2
  forward-compat key, so adding or stripping one reads as *"no change."* Python's native-mapping
  decode does not have it — **verified here rather than accepted from arch's summary of us**, which
  is the standing rule with our *code* as the subject instead of our filing record.

- **Python's unbounded `int` turns a decode failure into a silent comparison — and a
  parsed-but-unread field is not a checked one.** *Two security defects, 2026-08-17, both
  found by running core-go's validator rather than by any test of ours.*
  - *CAP-6a ingest.* A received capability whose `expires_at` / `not_before` /
    `created_at` is a bignum or negative must be refused (`GUIDE-CAPABILITIES` §6.2). In Go
    and Rust the CBOR decode into `u64` fails and the token never reaches the bounds check.
    `cbor2` hands back an arbitrary-precision `int`, so `2**64 + 1000 < now` is a
    well-formed comparison that answers **False** — the token is not rejected, not
    truncated, just found to expire after the heat death of the universe. Four of the six
    field×shape variants were honored; the other two were refused **by accident**, as
    ordinary expiry verdicts, which is exactly how a narrower probe reports this clean.
    **Where a peer language fails closed by decoding, we have to fail closed by checking.**
    Enforcement: `capability/temporal.py` — one predicate, seven call sites, plus
    `tests/integration/test_capability_ingest_temporal_cap6a.py` (which carries the probe's
    *teeth control*: the same construction with a normal expiry MUST be honored, or a
    refusal is attributable to the re-sign rather than the field).
  - *The §5.2 `peers` dimension.* `system/capability/token` has parsed `peers` since V6.0
    and **nothing ever read it**. Two halves were missing: the target peer comes from
    `extract_peer(execute.uri)`, not `local_peer_id`; and an absent `peers` defaults to
    `{include:[local]}` **and is still checked**. Since every grant in this repo omits the
    field, every capability we issued authorized dispatch into *any* peer's namespace — a
    foreign-namespace privilege escalation. The whole suite passed before and after the
    fix, because nothing in it ever dispatched at a foreign URI.
  - *And the fix for the second one was itself wrong once, in the same shape.* The first
    version derived `target_peer` **inside** `_resolve_for_dispatch`, which runs after
    `extract_handler_path` has stripped the peer segment — it read `system/tree`, answered
    "local", and authorized every foreign dispatch exactly as before. The new test passed,
    because it handed that inner function a full URI **production never gives it**: one
    parameter name (`path`) carrying two representations at two call sites. Only re-running
    core-go's probe caught it. **When you add a check, verify the value it reads is the
    value at *that* point in the pipeline, not the one the caller had** — and prefer a
    required keyword argument to a derivation, so the next call site has to state what it
    means instead of silently inheriting a pass. The test seam has to be the one production
    uses: an in-process dispatch at a foreign URI never reaches local authorization at all
    (`_is_remote_uri` routes it), so that test could not have measured the thing it named.
  - **The rule both teach:** *a field the type system parses is not a field the
    authorization path checks.* For every dimension a capability can carry, name the line
    that reads it — and if the answer is "the dataclass", that dimension is unenforced.
    Same shape as the validator-vs-consumer lesson above (§2.4 `exclude`), one layer down:
    there the field had a validator and no consumer; here it had a *parser* and no
    consumer.

- **ONE FIELD NAME FOR TWO MEANINGS FAILED CLOSED BY ACCIDENT, AND THE RENAME THAT FIXED THE
  NAME WOULD HAVE OPENED IT.** ***RATIFIED 2026-10-15*** (C-10). `parent` carried §5.5's
  chain link **and** S-15 rule 3's record of the token a mint was authorized by. The
  collision happened to be safe: present a stored handler grant as a `deliver_token` and the
  walker chain-walked across `parent`, found a token the grant does not attenuate, and refused
  linkage. **Rename the field and that accident is gone** — the walker sees no link, so the
  grant is a **root**, and a handler grant is granted by this peer, to this peer, signed by
  this peer. It verifies, and the registering token is never consulted.
  So the rename lands with its refusal: a presented capability carrying `minted_under` is
  `403 capability_denied` at §5.2 step 3, **at every link of the presented chain** — a
  leaf-only check leaves the same credential usable one delegation deeper.
  **The general shape: when a field is renamed, ask what the OLD name's wrong reading was
  doing for you.** Four readers had to move with this one (dispatch's rule-3 liveness read,
  `policy_entry_is_live`, and the two mint sites), and **a reader left on `parent` reads an
  ABSENT link** — which means *"the peer wrote this itself, bounded by what it declares"*, so
  the miss retires rule 3 at the one site that enforces it, silently.
  `capability/delegation.py` (the refusal, mutation-checked both ways),
  `tests/unit/test_c10_minted_under_is_never_presented.py`.

- **A RULE WHOSE DISCRIMINATOR IS NOT IN THE STATE CANNOT BE CHECKED — and the fix is to find
  one that is, not to weaken the rule.** ***RATIFIED 2026-10-15*** (`SA-PY-92`, ruled). We
  filed that B-2's no-grant case and §7.1's fail-closed case are *"the same observable"* and
  that reconciling them needed the dispatcher to know **who installed the handler**, which
  nothing records. Arch agreed and named a discriminator that **is** recorded:
  `expression_path` — whether the handler's code came from the tree. The property it protects
  is sharper than the one we described: **installing code is a different authority from
  writing data, and the grant is where the two are told apart.** Without the refusal, tree
  write at a path *is* code install at that path, running with every caller's authority up to
  its own `max_scope`.
  ⚠ **Read the discriminator from the TREE, never from the in-memory registry**: a handler
  written in by a tree write appears in no registry, and that is the install the rule exists
  to catch. `Peer._handler_is_entity_native`.
  **The filing lesson, for `FILING-AND-ARGUING-UPSTREAM`:** we offered three readings and the
  ruling took none of them — it took our *argument* (the discriminator is not in the state)
  and found a better discriminator. **Name the property that is missing, not only the readings
  you can see.**

- ⭐⭐ **A COMPARISON AGAINST A FIELD A THIRD PARTY CONTROLS CAN ONLY REFUSE A GENUINE
  SIGNATURE. IT CAN NEVER ADMIT A FALSE ONE.** *2026-10-29, core post-`0.8.3.30` C item 2,
  F173. Seven sites. Enforcement point: `entity_core.protocol.signature_binding` is the one
  locator — `pointer_candidate` returns the entity and compares nothing, `signatures_over`
  filters only in `included`, and `signed_by` is what every reader calls.*
  A `system/signature`'s `target`, `signer` and (removed) `algorithm` sit **outside** the
  signature bytes, so anyone holding the entity rewrites them. Comparing one at a pointer is
  therefore all cost: the math already refuses a false signature, and the comparison adds a
  refusal of a **genuine** one that a passer-by can trigger. **The asymmetry is the whole
  argument**, and it is why three drafts of *fix what a pointer may hold* were withdrawn rather
  than tightened — each closed one free field and the next review found another.
  The seven here: attestation's `_verify_one_signature`, quorum's K-of-N slot, registry's
  `_find_signature_for` **and** `_verify_proof_by`, relay's inbox-relay declaration,
  substitute's source entry, and the multi-granter count. ⚠ **Two were worse than a
  denial** — relay's and registry's read a *peer-relative* pointer, which normalizes into the
  **local** namespace: a slot claiming this peer signed someone else's statement.
  **`included` is the exception and the reason is bounded-ness**, not trust: there is no path
  there, so the fields are the locator. A reader that verified everything carried against every
  key it needs would find a relabel a field-filtering reader does not, and the two would answer
  one chain `200` and `403`.

- ⭐⭐ **THE WRONG ANSWER FROM A REFUSED CONSTITUENT IS AN UNDER-COUNT, AND AN UNDER-COUNT ON A
  THRESHOLD READS AS "THE WITHDRAWAL DID NOT REACH THRESHOLD".** *2026-10-29. Enforcement
  point: `capability/multi_granter.py` now calls `signed_by` and holds no comparison.*
  The live-signature count for a multi-signature granter re-tested `target` and `signer` on
  every candidate before verifying. **Same wrong answer the F159 decoy produced** — a count one
  short — now reachable by anyone who can rewrite a field on a signature they hold, with no
  grinding and no decoy. Worth separating from the general class because the *consequence*
  differs: elsewhere a refused signature denies one request, here it silently reverses a
  threshold verdict.

- ⭐⭐ **`extract_peer` RETURNING THE LOCAL PEER FOR A MALFORMED AUTHORITY IS DIMENSION 4
  CHECKED AGAINST THE ONE PEER EVERY UNSCOPED GRANT COVERS.** *2026-10-29, post-`0.8.3.30` D
  item 1, F195. Enforcement point: `extract_peer` is the first segment of `dispatch_path`'s
  result and returns `NO_PEER`; `tests/unit/test_an_address_names_a_peer_or_is_refused.py`
  round-trips the chain.*
  §1.4's grammar is `"entity://" peer_id "/" path`, and the dispatch chain already refused
  anything else — **the one place that read it differently was `extract_peer`**, which took the
  raw uri, split a `first_segment` the text never defines, and fell back to local. So the
  address check and the permission check disagreed about one input, and a sub-dispatch naming a
  malformed foreign authority was evaluated against **this** peer's scope.
  ⚠ **The fallback's legitimate case is peer-relative input** (`system/tree`), and the fix is
  not to delete it but to make it come out of the **one parser**: *two parsers of one uri are
  how the disagreement arose.* Three implementations answered this input three ways.

- ⭐ **"VERIFIED AS THIS PARTY'S STATEMENT" IS K-OF-N WHEN THE PARTY IS A QUORUM, AND THE
  SINGLE-SIGNATURE FORM REFUSES EVERY QUORUM STATEMENT.** *2026-10-29, companion item 18.
  Enforcement point: `attestation.verified_as_party`.*
  A quorum has no key and no signature names it as `signer`, so
  `verify_specific_signer(statement, quorum_id)` is `False` for every correctly K-of-N-signed
  publish. Item 18 read through a single-signature predicate therefore refuses the whole
  surface it governs.
  ⚠ **The re-entrancy guard is load-bearing, not defensive clutter.** Resolving a quorum's
  current signer set walks that quorum's own live update attestations, whose `attesting` **is
  the quorum** — so *"is this update verified as the quorum's?"* can ask for the signer set the
  walk is in the middle of resolving. The guard falls back to the single-signature form, which
  is what the code did before quorums were recognised here, so the fallback is a known answer
  rather than a guess.

- ⭐ **ITEM 15 NEEDS TWO CHECKS AND NOT ONE, AND A NON-ADMISSIBLE SUCCESSOR IS SKIPPED RATHER
  THAN TREATED AS DEAD.** *2026-10-29, companion item 15. Enforcement point:
  `attestation._is_superseded` + `_entitled_to_supersede`;
  `tests/unit/test_attestation.py::TestLivenessCountsOnlyVerifiedStatements`.*
  A successor must be `admissible` — verified as **its own** `attesting` party's statement —
  **and** verified as the party entitled to supersede, which is the **superseded** one's
  `attesting`. A correctly signed attestation by a stranger passes the first and fails the
  second, so running only `admissible` lets *foreign supersession* kill a statement.
  ⚠ **And *skipped* is not *dead*:** marking a non-admissible successor dead lets the walk
  continue **past** it to its own descendants, so a forged middle link still carries a kill
  from below. Skipping cuts the branch.

- ⭐⭐ **A STORE FALLBACK ADDED TO RESOLVE A LINK THE CALLER CANNOT CARRY WILL ALSO SILENTLY
  REPAIR A FORGED ENVELOPE, AND THE REPAIR ANSWERS `200`.** *2026-10-29, F174. Enforcement
  point: the leaf-hash guard in `auth.find_signatures_by_signer`, the
  `system/capability/` type guard in `peer._chain_lookup`, and
  `tests/integration/test_miskeyed_resolved_included_census_1_8.py`, which fails on
  either.*
  Two gate reds (`signature_keep_*`) both traced to the peer refusing its **own** minted
  connect grant: the chain walk read `included` only, so the parent the peer itself holds
  was *"not found"* and the signature it itself kept *"did not verify (depth 1)"*. The fix
  — fall back to the content store and the invariant pointer — closed both and **opened a
  §1.8 forgery**: the census substitutes each `included` entry in turn, and entries 3 and 4
  (the depth-0 cap signature and granter identity) went from `403` to **`200`**, because the
  peer now quietly rebuilt what the forgery had removed. The peer used authentic bytes, so
  nothing *looked* wrong — it simply stopped noticing that the envelope had been tampered
  with.
  ⚠ **The discriminator is not trust, it is OBLIGATION: what was the caller required to
  carry?** A client presents a capability, so the **leaf** and its supporting entities are
  its to supply — carried or refused, never recovered. An **ancestor** is the connect grant
  this peer minted one layer above what the client holds, which the client provably cannot
  carry. `collect_authority_chain` only ever resolves ancestors, so the leaf's own hash is
  the exact line; `verify_capability_chain` hands **one** lookup both the chain's parents
  *and* every level's granter identity, which is why the type guard is needed as well — an
  identity is always the caller's to carry.
  ⛔ **My own code comment asserted this was "not the fail-open of the same seam" because
  the lookup is content-addressed.** That reasoning is true of the *bytes* and irrelevant to
  the *defect*: content-addressing guarantees you resolve the right entity, and says nothing
  about whether you should have resolved it at all. ⚠ **The census file's docstring states
  as settled fact that *"there is no store fallback on this path"* — it is the written
  refutation of a go red. A change that silently falsifies a neighbouring test's stated
  premise is why that premise is written down.**

- ⭐ **A GUARD KEYED ON "THE REQUEST'S PRINCIPAL" AT A SUB-DISPATCH IS EVADED BY DEFERRING THE WRITE, AND WE SHIP THE
  DEFERRAL.** *2026-11-13, the `-H` review (py `-13-a` P-H-4, rust `-13-a` F2). Enforcement point: **none yet**.
  The candidate is an AST gate that no `emit` under `system/capability/{policy,grants}/` happens outside the core
  operations and bootstrap. It is owed with H2, not before.*
  go's G-H-2 judged an authority-store write by the principal of the incoming request. At a sub-dispatch that value is
  propagated attribution. §6.8 says it is never a gate, and the propagation itself is only a SHOULD. A handler that
  records its input and acts later writes with **no** principal, and the guard's own fallback then admits it.
  **Ours does exactly this:** `_RoleDefinitionWatcher.on_change_sync` (`entity_handlers/role.py`) fires on a role
  definition written by raw `tree:put` and re-derives under `wildcard_grants`, reasoning *"the writer already passed
  V7's tree:put check"*. A guard upstream does not bound what a hook does later with what it wrote.
  **The shape that holds is a closed set of writers at the write itself** (rust's §2): no sub-dispatch writes the store
  at all. ⚠ **Our `EmitPathway.emit` authorizes nothing**, so in this tree a dispatch-time check cannot see any of
  these writes. That is rust's F6, and it is true here too.

- ⭐ **A CAPABILITY A HANDLER HOLDS IS CHECKED FOR SCOPE ALONE AT THE LOCAL DISPATCHER. VERIFY IT WHERE YOU STILL HOLD
  THE ENTITY.** *2026-11-15, go `ROUTING-2026-11-14-d` item 5. Enforcement point:
  `tests/unit/test_standing_capability_sites.py` (a ledger of every `execute_with_capability` call site and the
  authority it spends) and `tests/integration/test_standing_capability_verified_item5.py`.*
  **Second instance, different shape** (T8's continuation `dispatch_capability` was the first), so by §3 this is a
  discipline candidate with its gate already in place. compute's `apply.capability` and the SDK dispatcher override
  both reached `execute_with_capability` unverified, and a revoked, expired, or unsigned `{"grants": …}` record
  dispatched. One kernel verifier now serves all three sites: `entity_core.capability.standing`.
  ⚠ **Verify at the site that still has the entity.** compute's dispatch bridge receives only `.data`, which has no
  hash to check a signature over. The check sits at the apply, where the resolved `Entity` is in hand.
  ⚠ **A record equal to `ctx.caller_capability` is not re-verified, by design.** That is compute's v3.9 E1 scope
  binding, the capability `verify_request` already verified on this request. Refusing it broke a spec'd pattern
  (`test_compute_apply_capability_field_overrides_dispatch_cap`). That is first-hop reasoning only. The sub-dispatch
  reading is `-H`'s, and arch `-15-a` §2.1 says to build nothing for it this round.
  ⚠ **A remote target's capability is not ours to verify**: it roots at that peer (`addresses_another_peer`).

- ⭐ **ABSENCE IS NOT AN ORIGIN. A CONTEXT SAYS WHOSE ACT IT IS, AND THE UNSET VALUE IS A CALLER'S.** *2026-11-23, core
  `-C` Amendment 1; `ROUTING-2026-11-23-a-…` §1.1. Enforcement points: `tests/unit/test_dispatch_origin.py`
  (every `HandlerContext(` in `packages/` states `origin=`, and every `_dispatch_local_execute` call does too) and
  `test_no_site_reads_an_absent_capability_as_the_peers_own_act` in
  `tests/unit/test_caller_capability_decode_refuses.py` (no truthiness or `None` test of `.caller_capability`, no local
  `isinstance(x.get("grants"), list)` decode, nothing named like a local *presented* predicate, outside an allowlist
  that says what each branch does).*
  Eleven sites read `{}`/`None` as *the peer's own act*. Four of them also read a present-but-undecodable value as
  absent. None was wire-reachable, because the wire refuses an absent capability and every sub-dispatch propagated a
  non-empty one. **That was luck, not a rule:** the first road to pass `{}` would have opened all of them. The fix is
  go's design: `HandlerContext.origin`, default `REQUEST`; `peer_own_act(ctx)` means absent **and** `PEER`. The
  dispatcher refuses a no-principal non-peer dispatch before the handler. The origin propagates into a sub-dispatch
  and becomes `REQUEST` when a sub-dispatch re-roots at a presented capability.
  ⛔ **The first gate (`test_no_check_is_gated_on_a_capability_decoding`) did not see four of the sites.** It matched
  only a check nested under truthiness and predicates *named* `at_a_callers_request`, and the misses were spelled
  `_presents_capability`, `_at_callers_request` and `_presented_capability`. **A gate keyed on a name finds the
  sites that used the name.** The second gate keys on the shape.
  ⚠ **Use the module-level `peer_own_act(ctx)` in production code, not `ctx.peer_own_act()`.** A `MagicMock` context
  answers a method call with a truthy mock, so a test would fail OPEN. Five test files build their contexts that way.
  ⚠ **What the mutation pass showed:** with all rows in place, removing the tree handler's entry refusal reddened
  nothing. `snapshot` and `diff` refuse on their own, so the row that holds it is `create`, which checks no caller
  path. Removing `identity_ctx`'s or `role_policy`'s `origin=PEER` reddens only the gate, not a behaviour row.
  History's rollback arm is unreachable with an absent capability (its `put` check refuses first), so the gate is
  its only hold.
  ⚠ **Open, routed as SA-PY-142:** `extension_execute` dispatches under a full-access grant. That grant is
  *presented*, so the origin does not apply, and the closure carries both the peer's own acts and acts for a
  subscriber. It states `REQUEST` and changes nothing until arch rules.

- **A SAFETY PROPERTY THAT HOLDS BECAUSE NOTHING AWAITS IS UNENFORCED — MAKE THE SPAN A PLAIN `def` AND GATE IT.**
  *2026-11-28, `-39-B` B1. Enforcement point: `tests/integration/test_b1_one_live_handshake_token.py` (not a coroutine;
  an AST walk finds no other slot writer; B1-a over sockets).* go and rust left several live handshake tokens for one
  identity because two sessions read the same slot prior across an `await`. py passed by accident: its read→revoke→
  write had no `await` in it, and nothing said it must not. It is now `Peer._record_handshake_token`, one `def`, the
  only caller of `_revoke_replaced_handshake_token` and of `write_session(minted_capability=…)`. **Ask the same of
  any check-then-write on an asyncio peer: what stops an `await` from landing between the halves?**
  ⚠ **Same round: `write_session` dropped the emit's status**, so a refused slot write delivered a token the slot (the
  index a withdrawal names) did not name. It raises `SessionWriteRefusedError` now. A write whose result is ignored is
  a write that is assumed to have landed.

- **AN ALLOWANCE WIDENS ACCESS, SO ONLY `true` CARRIES IT.** *2026-12-08, CR-4 at the 0.8.4.10
  fold; go `-08-b` §2. Enforcement point:
  `tests/integration/test_compute_a_reactive_re_evaluation_verifies_its_installation.py::test_cr_4_only_the_value_true_carries_the_allowance`.*
  Compute read `allowances.content_store_access` with `bool(...)`, so `1`, `"yes"` or `[True]` let an
  evaluation resolve any hash in the store. A field that *narrows* can fail open on a loose read
  only by being ignored; one that *widens* fails open on any truthy value. **Searched every
  `allowances` reader:** query compares `scope == "content_store"` exactly and delegation compares
  allowances by byte equality, so this was the one instance. 3.40 names no value; the reading is
  shared with go and routed.

- **A FIXTURE WITH NO RESOLVER HID WHOSE DECLARATION A GRANT ENTRY IS READ UNDER.** *2026-12-09, the
  no-resolver sweep after `-08-u`. Enforcement points: `test_every_grant_entry_reader_names_its_declarations.py`
  (the resolver is read only through `constraint_keys_declared`), and two strict-xfail rows in
  `tests/unit/test_substitute_consult_declarations.py`.* `query.py` and the substitute consult answered `None` — *do
  not skip* — for a context with no `constraint_keys_for`, and ten fixtures relied on it. Given the **production**
  resolver (a built peer's `_declared_constraint_keys`), the query rows pass and the consult rows cannot: a built
  peer declares neither `source_peer_id` nor `substitute_types` for `system/substitute/sources`, so a constrained
  consult entry is skipped. Two layers: py lists both keys on `system/substitute/http`'s manifest, and a
  declaration stored at `system/substitute/sources` is not read either, because `_declared_constraint_keys`
  reads the declaration of the runnable body `_resolve_handler` falls back to (`system/*`). Not wire-reachable
  (py's content handler never runs the chain); the consult fixtures use `tests/substitute_declarations.py` until
  both rows flip. **A hand-written resolver states what you think production declares; give a fixture the real
  one and it tells you.** Same pass: compute's `_installation_entry` read `COMPUTE_HANDLER_MANIFEST`'s literal,
  which a re-registration or `without_type_registration()` makes disagree with what `install` was decided
  under; it reads the resolver now (`test_compute_installation_entry_reads_the_stored_declarations.py`).

- ⚠ **A TERM THAT DROPS OUT MUST DROP OUT BEFORE EVERY READER OF IT, NOT ONLY THE ENCODER.**
  *2026-12-10, `-N` Am. 1 R-A5. Enforcement point:
  `tests/integration/test_n_caveat_mint_rows.py::TestCaveatMint8::test_an_unrepresentable_bound_drops_out_and_the_token_is_reused`.*
  Under a chain whose `max_delegation_ttl` is 2^64−1 and no `ttl_ms`, `create_capability_token` rightly omitted the
  unrepresentable `expires_at`, but `_handshake_token_is_reusable` still read the raw lifetime, so a token with no
  expiry was never "reusable": every reconnect minted a new one and B1 revoked the token in use, with its delegations.
  go's twin of the defect wrapped the arithmetic instead; the cause at both was a bound computed in one place and
  re-derived in another. **Compute a dropped term once (`handshake_terms`) and hand the result to every reader.**

- ⚠ **STATE BUILT BESIDE A HANDSHAKE MUST TAKE THE HANDSHAKE'S FACTS. A DEFAULT THAT IS THE COMMON CASE READS AS THE
  FACT.** *2026-12-10, keystone K-09c-3. Second instance (the first was the dead `PeerConnectionState.channel` field),
  so a candidate discipline. Enforcement point: `tests/integration/test_reentry_over_plain_signs_expires_at_4_2a.py`;
  the candidate gate is every `PeerConnectionState()` construction setting `connect.channel`.*
  `Peer._attach_dialed_connection` built the serving state for a session this peer dialed without the binding, so
  `ConnectState.channel` kept its `"ecs"` default and `_request_is_unprotected` judged every dialed session secure.
  Over `plain`, a request with no `expires_at` from the other end was served `200` where core §4.2a says `400`. Every
  test of the refusal used an accepted session, which is built with the binding.

- ⚠ **A RECORD THAT NAMES STORED AUTHORITY ARMS ONLY IF ITS VALIDATING OPERATION WROTE IT — AND EVERY WRITER OF THAT
  KIND, FIXTURES INCLUDED, MUST LEAVE THE PROOF.** *2026-12-11, binding-admits §20.1/§22 (G-10j-R1, G-10j-2). Four
  sites were live here at once: continuation advance, compute re-evaluation (and its freeze, which also writes the
  planted `result_path`), REVISION `applying` recovery, IDENTITY `peer_config` (mint and agent anchor). Enforcement
  point: `EmitPathway.armed_records` (`entity_core/storage/armed.py`), the plant rows in
  `tests/integration/test_binding_admits_22_planted_records.py`, and its two writer gates (continuation and
  `peer_config` writers).* The proof is a digest of the record minus the members its own life mutates, keyed by
  (kind, path); the end event removes it. **Turning it on made 49 fixtures go red** because they bound records the
  way a planter would: a fixture that stands in for `install`/`configure` binds through
  `tests.continuation_caps.bind_as_installed` or `tests.identity_round_helpers.mark_configured`. A record that IS the
  authority (role data, a LOCAL-FILES root) is §22.0's administration kind and gets no proof — the observer that
  minted from it is what was removed.

- ⚠ **A HOOK, SWEEP, TIMER OR RECOVERY WRITES THROUGH ITS HANDLER'S OWN-CODE PATHWAY AND DISPATCHES WITH `acting_as`
  — NEVER THE RAW PATHWAY, NEVER A PEER GRANT.** *2026-12-11 (second session), core `-C` Am. 8 §14, arch `-10-c` ①,
  G-10c-R1. Twelve sites wrote with no authority at once: IDENTITY ×3, ROLE's sweep, auto-version, CLOCK, HISTORY,
  SUBSCRIPTION's markers and terminations, COMPUTE's freeze, DISCOVERY's candidates, and NETWORK's timer dispatched
  under a full-access grant. Enforcement point: `entity_core/storage/own_code.py` (`own_code_pathway`,
  `own_code_context`; `extension_execute(acting_as=…)`), the per-site arms in
  `tests/integration/test_c_am8_row64d_own_code_writes.py`, the coverage row in `tests/unit/test_own_code.py`, and
  `tests/unit/test_pathway_keyed_registries_key_on_the_real_pathway.py`. The candidate gate is a census of
  `_add_internal_hook` registrants that write.* A new own-code site also needs its paths in the handler's declared grant
  (`builtin_scopes`), and the fixtures that drive it over a bare `EmitPathway` need `tests.own_code_grants.grant_own_code`
  — a bare pathway has no resolver, so own code there writes nothing (that is the point). **Not here:** a write FOR a
  principal (a COMPUTE result, a delivery, REVISION's completion) runs on that principal's stored authority re-checked
  at the write (arch `-10-s` G-10g-3), not on the handler's grant. CONTINUATION's grant is `*` on everything, so its
  sweeps convert to a judge that refuses nothing until it narrows.
