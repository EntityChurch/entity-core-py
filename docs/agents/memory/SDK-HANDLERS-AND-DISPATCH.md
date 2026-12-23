# The SDK tier, handler surfaces and dispatch

**When to open this:** Open this when wrapping a handler operation in `entity-sdk`, or when a change touches the dispatcher.

`SDK-EXTENSION-OPERATIONS` drift against the normative extensions, what an SDK absorbs at a `MAY`, the two dispatch paths, and values carried in two representations across a boundary.

> These entries were moved verbatim out of `AGENTS.md`. Each is a finding with a
> mechanism and, where one exists, a named enforcement point. An entry that could
> become a check should become one — and then it leaves this file.

---

- ⛔ **A WRITE A SUBSCRIBER MUST SEE GOES THROUGH THE EMIT PATHWAY, ON THE EVENT LOOP. OFF EITHER, NOBODY IS TOLD.**
  *2026-12-16, the host/filesystem watcher. Enforcement point: `test_delete_unbinds_through_the_pathway_so_subscribers_see_it`
  for the one fixed site; candidate gate, not built: a census of `entity_tree.set(`/`.remove(` in `entity-handlers`
  with a ledger, as the 404 census keeps one.* Two shapes in one session. **(1)** `host/filesystem:delete` unbound
  with `entity_tree.remove(...)`, so no follower, sync or revision tracker ever saw a host-file deletion. **(2)**
  `EmitPathway` schedules subscribers with `asyncio.get_running_loop()` and **silently drops them** when there is
  none, so an emit from an executor thread binds and tells nobody. The watcher reads and chunks on the executor and
  writes on the loop for that reason. **Thirteen other handler sites mutate the tree directly, none audited for
  *should a subscriber see this?*** (`clock.py` ×3, `capability.py`, `registry.py` ×3, `continuation.py`,
  `discovery.py`, `revision.py` ×2, `compute.py` ×2, on 2026-12-16). Some are surely deliberate. That is the audit owed.

- ⛔ **A HOOK THAT WAKES ON ANY PUT, BESIDE A RECORD KEPT IN THE STORE, WAKES ITSELF.**
  *2026-12-16, HOST-FILESYSTEM §5.6. Enforcement point:
  `test_a_refused_write_is_not_retried_by_bytes_arriving`.* The pending-write hook retried every pending reverse
  write, the refused ones too, on any new content-store hash. Once the disk-state record was bound in the store, a
  refusal's own record (a new time, so a new hash) fired the hook that retried and refused again: §5.3's *never in a
  loop*, broken by the persistence that §5.6 asks for. A content hook filters by type, chunk and blob here, and a
  retry names its trigger.

- ⛔ **A ROAD THAT FORWARDS A REQUEST FORWARDS EVERY MEMBER THE REQUEST TYPE DECLARES — OR THE ROW THAT NEEDS ONE HAS
  NO SITE.** *2026-12-15. Enforcement point:
  `tests/unit/test_revision_fetch_frontier_and_since.py::TestRevFrontierCaller404` (it asserts what was sent).*
  Client-mode `fetch` builds its outbound `fetch` from `since`, `depth` and a deepen, and dropped the caller's
  `frontier`, a declared `fetch-params` member. So REVISION 3.19's `REV-FRONTIER-CALLER-404` could not be driven at
  all, and the `incomplete_walk` arm it corrects looked right because nothing could reach it. Read the row's setup
  as a request this peer must be able to send, and assert the bytes sent, not only the answer.

- ⛔ **A REFUSAL THAT RUNS AFTER THE DELETE SPENDS. IN A CONSUMING OPERATION, EVERY STEP THAT CAN FAIL RUNS BEFORE IT.**
  *2026-12-09, CONTINUATION resume R1/R4. Enforcement point:
  `tests/integration/test_continuation_resume_is_judged_before_it_consumes.py`.* `resume`'s bound ran before the
  delete; the mint it protected ran after, so a token that could not be minted still consumed the entry, and the
  resumer was told `202`. The test is not *is the refusal early* but *can anything after the delete fail*. A second
  shape found the same round: types no specification defines (`resume-result`, `abandon-result`, `advance-result`)
  recurred three times before a gate existed; it is now one, in
  `test_continuation_answers_and_suspensions_are_typed_as_the_spec_types_them.py`.

- ⚠ **AN OPERATION THE MANIFEST DOES NOT DECLARE COSTS THE WHOLE GRANT ENTRY THAT NAMES IT.**
  *2026-12-09, `local/files:get-request`. Enforcement point: the manifest row in
  `tests/unit/test_local_files_get_request.py`.* The advertised served-scope filter drops any grant entry naming an
  undeclared operation, so with `get-request` routed but undeclared even `local/files:write` answered `403`. A test
  using `handlers: ["*"]` passes regardless; use a narrow grant. A connecting peer receives `with_default_grants` only
  under `debug_mode(True)` or an admin identity.

- ⭐⭐ **A WRITER THAT IS NOT A HANDLER MUST STATE ITS EMIT CONTEXT. A SHIM STANDING IN FOR A `HandlerContext` RAISED,
  AND THE FIRST FIX FED ON ITS OWN OUTPUT.**
  *2026-11-24, SUBSCRIPTION §4.7. Enforcement point: `tests/integration/test_subscription_lost_markers_4_7.py`
  (`…does_not_feed_on_its_own_markers` is red with the guard off).*
  The subscription engine's one `lost`-marker binder handed `_bind_lost_marker` a two-attribute shim, and
  `EmitContext.from_handler_grant` read `remote_peer_id` off it and raised inside the binder's own `except`. So **every
  marker the engine ever bound was logged as F11 and lost**, the sender-side rejected mirror included, and no row read
  one. The binder now takes an `emit_ctx`.
  ⛔ **Then the fix looped.** A marker is a tree write. A subscription on `*` whose deliveries fail was notified of each
  marker, failed again, and bound another. go never sees this because it binds into the location index, which fires no
  event. py's `emit` does fire one, so the engine skips its own tagged marker writes.
  ⚠ **Any engine that writes the tree in response to the tree needs this guard.** The republisher and the root tracker
  both carry a self-write tag for the same reason.

- ⭐⭐ **A RESULT NARROWED AT A CONVERSION SEAM: THREE IN ONE ROUND, EACH A DIFFERENT FIELD.** *Candidate.*
  *2026-11-17, -I/-K. Enforcement points: `tests/unit/test_tree_removal_cascade_halt.py`,
  `tests/integration/test_k_issuance_records.py::TestAFailedRecordWriteDeliversNothing` (the status on the wire), and
  `tests/integration/test_pd2_connects_then_gates.py`'s refused twin (the remote code).*
  - `tree:put`'s removal arm **discarded** `EmitPathway.delete`'s result, so a halted cascade answered `200`.
  - The connect refusal arm sent every status but 401/409 as **`400`**, so `403 capability_revoked` arrived as
    `400 capability_revoked`.
  - Both remote-response conversions set **no `code`**, and read `message` where a `system/protocol/error` does not keep
    it, so a remote `403 capability_denied` arrived as `(403, None, '')`.
  None was visible until a new rule made the dropped field the verdict (-K's failure status, -I's target refusal).
  ⭐ **The check, when a change moves a verdict to another component: find every place that verdict is converted
  between shapes, and assert the field the change relies on survives it.** Not yet a gate; three shapes in one round
  is the promotion ladder's evidence, but there is no single grep for "a seam that drops a field".

- ⭐⭐⭐ **WHEN INGESTION STOPS PERSISTING WHAT A REQUEST CARRIES, EVERY HANDLER THAT READ A
  CALLER-SUPPLIED HASH FROM THE CONTENT STORE BREAKS — AND THE LOCAL SUITE CANNOT SEE IT,
  BECAUSE OUR OWN TESTS BUILD THE HANDLER CONTEXT DIRECTLY.**
  *2026-10-09, core post-`0.8.3.25` rev 9 S-10 (*"carrying a thing persists nothing"*).
  Enforcement point: `HandlerContext.resolve_carried`, and the rule is **use it for any hash
  that arrived in `params`, a `resource` target, or any other caller-supplied field**.*
  Until revision 9, every entity any caller carried was in the content store by the time a
  handler ran, because ingestion wrote it. So `content_store.get(a_hash_from_params)` worked,
  and **139 such reads exist in `entity-handlers`**. With carriage persisting nothing those
  reads return `None`. The cohort gate found four categories red from it in one run:
  `tree_operations` 12 F (eight `diff_*`, all cascading from `diff_execute` → `404
  snapshot_not_found` for snapshots **in the very request that asked**), `subscriptions` 28 F
  (one real failure, `subscribe` → `400 deliver_token not found`, and 27 blocked on it),
  `liveness` 6 F (its harness subscribes), and `entity_native` 1 F.
  ⭐ **This is the MIRROR of the fail-open go found us at last round, from the same sentence.**
  go's `-08-a` §4.2 warned *"the request needs the view to resolve anything at all"*; there a
  granter that stopped resolving **fell back to this peer**, so a bare `*` on a foreign grant
  covered our namespace — fail-open. Here the same removal fails **closed**. One sentence, two
  directions, and **the only instrument that found either was a cross-implementation run**: a
  5,448-green local suite was green through both.
  ⚠ **The cascade count is the trap in reading the result.** 57 F looked like a catastrophe
  and was **three** real defects plus blocked dependents. Read the first FAIL in each
  category before counting; *"blocked: depends on"* is not a finding.
  ⚠ **And do NOT use `resolve_carried` to decide what this peer has already committed to.** A
  question about durable state answered through the request's view reads the request's own
  request-scoped entities as committed — go's trap, and it cost them a run.


- **Two hand-rolled copies of one traversal are one defect with two consequences, and the measured
  one is not the worse one.** *Candidate, 2026-08-22 — the two-representations law with a
  **traversal** as the subject, found while fixing D8.* `_walk_deps` (reactive dependency
  registration) and `_audit_walk` (install-time static audit) each carried their own copy of the same
  four-case enumeration. Arch measured `_walk_deps` and named its failure: a reactive expression that
  evaluates once and is never woken. **`_audit_walk` has the same gap with a worse consequence** — a
  `compute/apply` nested past the enumerated shapes is never reached, so its install-time
  capability/resource check and the F5 structural error never run, and the subgraph installs clean.
  Nobody named that site, in any of the three seats' reports. **The check:** when a routed finding
  names a function, grep for the *concept* rather than the identifier — a traversal, a matcher, a
  validator — and fix the class. The second copy is always the one written for a narrower purpose
  before the rule existed. Enforcement point: `_referenced_entities`, the single traversal both
  walkers now call, plus
  `test_compute_d8_walk_completeness.py::TestTheAuditWalkerSharesTheTraversal`, whose F5 row is the
  one with teeth.

- **Two representations of one value is a bug that hides until the boundary — cover the
  form your own tests never mint.** `compute/error` is carried two ways here: `make_error`
  returns a **dict**, a stored error *literal* resolves to an **`Entity`**. Every
  evaluator-internal consumer goes through `is_error`, which handles both, so the split was
  invisible — right up to the compute→non-compute crossing, where two of three paths
  assumed dict, the `Entity` fell through `_as_entity` as `primitive/any`, and cbor2 killed
  the inbound handler task (`CBOREncodeTypeError: cannot serialize type Entity`). The peer
  then answered **nothing**, so the caller saw an i/o timeout — a serialization bug wearing
  a network bug's costume, and the worst shape a failure can take.
  **Why our suite missed it for so long:** every pre-existing error-propagation test
  triggers errors with *unresolvable hashes*, which mint the dict form. ~300 compute tests,
  100% on one of the two representations. **The check:** when a value has more than one
  in-flight representation, find the boundary functions (anything that returns to the wire,
  the tree, or the content store) and parametrize over *both* forms — the one your test
  helpers construct is not the one that breaks.
  **Third instance, 2026-08-16 — the same law twice more, so read the two refinements it
  forced** (arch's SA-9 `store` ruling, `662e409`):
  - *One value can have two boundaries wanting two answers.* The fourth crossing arrived
    and it did **not** want `error_to_wire`. §2.4 splits them: the **in-flight/dispatch**
    crossing (the F10 status-200 error-as-value) MAY carry `message`/`at`; a **written,
    content-addressed** crossing (§7.2 `result_path`, SA-9 `store`) is `{code}` **alone**,
    or two conformant peers writing the same error to the same path get different hashes.
    The enforcement point is the pair — **`error_to_wire` for the wire,
    `error_materialized` for a write** — and a fifth crossing picks by asking *do these
    bytes get hashed?*, never by copying whichever neighbour it found first.
  - *A predicate can fold two opposite things into one answer.* `resolve_or_error` returns
    the same `is_error` verdict for **resolution failed** and **resolved to a
    `compute/error` literal**. Every consumed operand short-circuits on both, so the fold
    was invisible — until `store`'s write payload, where they are opposites (a literal is
    a value the caller asked to store; a failure never became one). `entity-core-go` has no
    such hazard: there the two are different *types*. **When a helper answers a predicate
    for two causes, check whether any caller needs them apart before you exempt it.**
  **Fourth instance, 2026-08-17 — the law jumps from values to the gates that watch them.**
  Building the presentation-purity gate (`test_package_layering.py`), the first draft
  budgeted one form of protocol leakage: the `{"type", "data"}` envelope literal. But
  protocol leaks into a renderer **three** ways — hand-built payload, raw `.execute()`
  dispatch, hand-built `entity://` addressing — and the CLI does all three (8 / 17 / 21).
  A gate watching one form **reports the other two as clean**, which is worse than no gate:
  it converts an unmeasured risk into a false green. Same law, new subject — *one concern
  with several representations, coverage on one of them* — except the thing under-covered is
  now the **enforcement point**, so the failure is silent by construction.
  **The check when you write a gate:** enumerate the forms the thing you are forbidding can
  take, and budget each separately. If you can name a second form and your gate does not
  count it, the gate is not yet a gate.
  **And measure the budget, never guess it.** That same first draft asserted a budget of 17
  from *"one envelope per subcommand"* reasoning. The staleness half of the ratchet — an
  entry that overstates reality fails too — reported the real figure as **8** on the first
  run. **A ratchet must fail in both directions**: a too-loose budget is cover, and it is
  the direction an author's own estimate always errs. The gate's first act should be able to
  correct its author; this one's was.
  **Fifth instance, 2026-08-17 — a config field has two sites, and the tests all pile onto
  the validator.** `EXTENSION-REVISION` §2.4's `exclude` is *checked* at config write
  (§4.4.17 V1-V5, which refuses `auto_version: true` without the required patterns) and
  *used* at snapshot build (§4.4.1's `compute_versioned_bindings`). This repo implements
  the first and **not the second**: `_get_snapshot_bindings` never reads the config, so an
  exclude list is validated, stored, and applied to nothing — and a py peer's trie root for
  a configured prefix differs from go's, i.e. different version hashes for identical
  content. All ~87 revision tests exercise the validator; none drove the snapshot. **The
  check: for any field with a validator, find the consumer and test *there* — a validator
  proves the field was accepted, never that it acts.** Filed as SA-PY-8 (the auto-version
  half is a genuine spec question), pinned by
  `test_commit_does_not_yet_apply_config_excludes`, which fails when the fix lands.

- **`SDK-EXTENSION-OPERATIONS` has drifted from the extension specs it summarizes — check
  both before implementing a wrapper.** *Ratified 2026-08-17 — three instances in one
  session (SA-PY-2, -3, -4), across two unrelated extensions.* The SDK doc is *the document
  an SDK author reads*, and on every wrapper built this session it disagreed with the
  normative extension: §3's `events` vocabulary (`put`/`remove` vs the pinned
  `created`/`updated`/`deleted`), §3's `rate_limit` unit (per-second vs per-minute, 60×),
  and §6's whole query result shape plus an operator name (`entries`/`content_hash`/`neq`
  vs `matches`/`hash`/`not_eq`).
  **Triage by failure mode, because they are not equally dangerous.** SA-PY-4's items all
  fail *loudly* — a `KeyError`, a `400` — and cost one debugging session. **SA-PY-2 fails
  silently**: a subscription built from the SDK spec is created, returns an id, appears in
  the tree, and never fires for its entire lifetime. That is the one worth finding first,
  and the class to hunt for in every remaining extension: *a value compared by equality
  against a list the other document spells differently.*
  **The procedure:** open the extension's normative schema section **alongside**
  `SDK-EXTENSION-OPERATIONS` before writing the wrapper, and where they differ, implement
  the extension, absorb the difference at the SDK boundary, and file the SA. Never resolve
  a disagreement by picking the doc you happened to open. Enforcement point: an SA entry
  per divergence plus a test that drives the *engine's own* predicate with the SDK doc's
  spelling — `test_the_pre_ruling_spelling_would_have_matched_nothing` is the template,
  because it proves the contradiction against the implementation rather than arguing it
  from two texts.
  **Outcome, same day:** all three ruled in our favour at `SDK-EXTENSION-OPERATIONS` 0.8.1
  as SA-2 / SA-3 / SA-4, each recording the pre-ruling text inline. The proof-against-the-
  engine test is what made them decidable rather than arguable — write that test first.
  **Fourth extension, same day — and the drift is not only in names (SA-PY-5, SA-PY-6).**
  §4 vs `EXTENSION-REVISION` diverges in **seventeen** places: thirteen params/result rows
  and four rows about *which layer an operation lives in*. The second class is new and is
  worse, because following it means **building the wrong thing** rather than misspelling a
  field — §4 files `pull`/`push`/`diff`/`cherry-pick`/`revert`/`find-ancestor` as SDK
  workflows the extension makes handler operations, and tells you to write branches and
  tags as plain tree puts at **unhashed** paths (`system/revision/branches/{name}`) that
  the handler, which reads `system/revision/{H}/branches/{name}`, never looks at. The
  branch write returns 200 and reads back with `get`; every revision operation says the
  branch does not exist. Worse still, §4's client-side `checkout` recipe ("read trie,
  batch-write bindings") violates §4.4.4's version-transcription invariants — wrong diff
  baseline, and deletion markers bound into the live index. **So the check is not only
  "does this field have the same name?" but "is this even an SDK's job?"** — and the answer
  lives in the extension's §4.1 manifest and §4.2 core/convenience table, which is the
  first thing to open on any wrapper.

- **An absorption is a debt to the ruling, not a permanent feature — retire it when the
  spec lands.** *Candidate, 2026-08-17, and the first thing a ruling asks of us.* While an
  SA is open the SDK absorbs the divergence so callers see one behaviour. **The moment
  upstream rules, the compatibility path names a vocabulary no document defines**, and an
  SDK accepting a spelling nothing sanctions is manufacturing precisely the local
  divergence this repo exists to *find* in other people's stacks. `AGENTS.md`'s no-legacy
  rule is not a separate concern; this is what it is for. Retired at the SA-2/-3/-4
  rulings: the `put`/`remove` subscribe alias, the `neq` operator alias, and
  `QueryResult.entries` / `Match.content_hash`.
  **Two things the retirement has to get right, and both were nearly missed:**
  - *Check whether the retired spelling is still normative somewhere else.* `put`/`remove`
    are **not** dead — they are `ChangeEvent.event_type` in `SDK-OPERATIONS` §6.1, the L1
    `watch()` surface. So the caller passing `put` to `subscribe` is confusing **two real
    vocabularies at two levels**, not typing badly. Deleting the alias silently would turn
    a documented confusion into a bare "invalid". The 400 names the level each belongs to
    and gives the mapping.
  - *Say which ruling moved it.* A caller on a pre-ruling copy of the doc made a
    **documented** mistake. `neq` raises an error naming SA-4 and the new spelling, not
    "unknown operator". An error that only refuses makes the reader re-derive what the
    corpus already decided.

- **A second dispatch path is a second boundary, and the in-process one is the untested
  half.** ***RATIFIED 2026-08-18*** *— third instance, and the first where the untested half
  was an* authorization *check rather than a lookup. Filed as a candidate 2026-08-17; the
  two-representations law again, subject = the pathway.*
  **The instance that ratified it.** §5.2 requires all four grant dimensions at dispatch and
  names the handler's own check *secondary*: "the dispatch-level `check_permission` handles
  the primary resource check." `handle_execute` ran it. `_dispatch_local_execute` accepted
  `resource_targets`, forwarded them into the child `HandlerContext`, and consulted
  `grant.resources` **nowhere** — so on a sub-dispatch the primary check was absent and the
  secondary one exists in **8 of the 70** non-`__init__` modules in `entity-handlers`.
  `system/handler:register` is the sharp end: §6.2 assigns the authorization of the install
  path to precisely that check and the handler performs none, so under a grant scoped to
  `app/*` a sub-dispatch reached it with pattern `pwn`. Fixed `00b2c05`.
  **`entity-core-go` has the same gap** (`makeLocalExecute`, `core/protocol/local.go`,
  `41ecf0b`: `CheckPermission(types.ExecuteData{Operation: operation}, …)` — a literal with
  `Resource` nil, while `childResource` is computed twelve lines later for the child
  context). rust unverified. So this is not a py quirk; it is the shape the *cohort* gets
  wrong, which is the argument for making it a standing rule rather than a fixed bug.
  **Why the suite was no help, and the part to carry:** every join/continuation test here
  drives a **stub** `_execute_dispatcher`. 3667 tests, and not one exercised real in-process
  authorization. *A test that substitutes the dispatcher cannot be evidence about the
  dispatcher* — when the thing under test is the seam, the stub is the bug's hiding place.
  **Second instance, 2026-09-09, at the same seam and in the opposite direction (SA-PY-45).**
  Landing PD-2's outbound check took `convergence.rexec_delivered` FAIL against a **4359-green**
  tree — a cross-peer continuation advance stopped being delivered. Same cause, one layer out:
  every continuation *cross-peer* test here also drives a stub, so the suite could not see a
  change to the real outbound path either. **The first instance was a missing check the stub hid;
  this one is an added check the stub hid.** A stub is not biased toward false green or false red
  — it is blind, and what it hides is whatever you just changed.
  **The consequence for scheduling, which is the actionable half:** a change to the dispatcher is
  a change **no local run can measure**, so the cohort validator is not a final gate for it, it
  is *the* measurement — run it before believing a dispatcher diff, not after. Here the two-peer
  check found a cohort-wide spec conflict that three green suites had no way to surface.
  Enforcement point: `tests/integration/test_authz_resource_dimension_in_process.py`,
  which drives a synthetic handler that performs **no** `check_caller_permission`, so the
  assertion is about the dispatcher's verdict and not a handler's, with in-scope controls on
  both seams and the wire rows in the same file.
  **And the fix's own fallout is the lesson's second half.** Running the check for the first
  time turned core-go's `join_target_received` PASS → WARN, deterministically. Traced (A1)
  from the peer's log — `[dispatch:internal] resource scope denied` — to a §5.5a granter-frame
  question nobody had an opinion on *because nobody was checking*. **Adding a check that
  should always have run is a behaviour change; budget for the second finding it exposes.**
  Filed SA-PY-9 (does §5.2 bind internal sub-dispatch) and SA-PY-10 (which peer frames a
  stored `dispatch_capability`).

- *(the candidate that became the rule above)* The registry handler found its §6a.9 layer-1 proof (the bundled `system/peer`
  + `system/signature`) by searching the tree and the content store. Both are populated on
  the **wire** path, where `_store_included_entities` persists `included` on receipt (V7
  §1.5). An **in-process dispatch has no receive step** — the bundle exists only as
  `ctx.included` (V7 §3.3 v7.51), which `capability.py`, `relay.py` and `identity.py`
  (SI-11) all read and registry alone did not. So a correctly signed request got
  **`401 signature_invalid`**: an authentication verdict handed to a caller who failed no
  authentication, which sends the reader hunting a key problem that does not exist.
  **Why nothing caught it:** every caller was the CLI reaching a peer over a connection.
  The defect surfaced on the *first in-process caller registry ever had* — an
  `EntityClient` composed over `HandlerContextDispatcher` — i.e. it was created by
  building the SDK tier, not found by it.
  **The check:** `EntityClient` composes over a `Dispatcher`, and there are two
  (`HandlerContextDispatcher` local, connection-backed remote). When wrapping a handler
  that reads *anything* off the envelope — `included`, bounds, author attribution — drive
  it on **both**, because "works over a connection" is not evidence about the local path
  and every existing test of that handler used the same one. Enforcement point:
  `tests/integration/test_sdk_registry.py::TestLayer1ProofReachesTheHandlerOnBothDispatchPaths`.
  And when reading a bundled entity, **validate the hash before trusting it** (§1.8): the
  map key is the sender's claim, so `_bundled` returns nothing unless the entity hashes to
  the key it arrived under.

- **`EmitPathway.subscribe` accepts any pattern and silently matches nothing.** Its
  matcher (`_pattern_matches`, `storage/emit.py`) handles `*`, `prefix/*` and exact, and
  falls through to an **exact string compare** for everything else. So a reserved form
  like `docs/*/intro` registers without error and never fires, for the life of the
  process — a subscription to nothing, with no moment at which it looks wrong. **Audited
  2026-08-17: every in-tree caller subscribes `"*"`, so nothing is currently dead**, and
  the only caller-supplied pattern is the diagnostic tap's. `entity-sdk` converts the
  unsupported forms to a 400 at its boundary (`validate_watch_pattern`), which is the
  §6.1 status for invalid pattern syntax. **The peer's behaviour is pinned by a test**
  (`test_the_peer_really_does_accept_and_never_match`) rather than asserted in a comment,
  so if core ever starts rejecting or supporting the form, the SDK check gets revisited
  instead of quietly becoming wrong.

- **A spec `MAY` is cross-peer nondeterminism the SDK absorbs, not nondeterminism it
  forwards.** *Candidate, 2026-08-17 — bit us once, at the first operation we built.*
  `SDK-OPERATIONS` §3.4 lists 404 for `remove` and then says *"implementations MAY
  silently succeed."* Our tree handler silently succeeds; a conformant peer may 404. The
  first draft of `EntityClient.remove` exposed a `missing_ok` flag — which **forwards the
  coin flip to the caller**: identical caller code raises against one peer and not
  another, and the defect surfaces only on contact with a second implementation. That is
  precisely the class of bug this repo exists to *find* in other people's stacks, so
  shipping it in our own SDK would be an unusually poor trade. **The rule:** at a `MAY`,
  the SDK picks one branch, once, and documents which — every peer then looks the same
  from above. Where the caller genuinely needs the distinction, give them a separate
  operation that answers it directly (here: `has`), never a flag that means "tell me
  whichever thing this particular peer happens to do."
  **The enforcement point** is a test per absorbed `MAY` that drives *both* peer
  behaviours — one against the real peer, one against a stub returning the other answer —
  and asserts the SDK surfaces the same result. `test_sdk_l1_operations.py`
  `test_remove_is_idempotent` + `test_a_404_from_a_peer_that_reports_one_is_also_absorbed`
  are the pair. A single-sided test proves nothing here: our peer only ever produces one
  of the two answers, so the untested branch is the one that breaks on contact.

- **A `[MUST]` APPLIED AT N CALL SITES IS N CHANCES TO FORGET IT, AND THE SITES THAT GET
  FORGOTTEN ARE THE REFUSAL SITES.** ***RATIFIED 2026-10-15.*** §3a makes every
  EXECUTE_RESPONSE signed; `Peer._send_locked` had **38** callers and four more response
  paths written around it, and **all four of the ones that bypassed it were refusals**: the
  HTTP path's two (a non-EXECUTE root, the pre-establishment `401`), the TCP
  pre-establishment unknown-root-type refusal **on its `else` arm**, and `_handle_connect`'s
  *"No capability grant for this peer"* `403`. Three are on paths no cohort probe drives, and
  over a binding without C-1 the symptom is a **hang at the far end with every step here
  reporting success** (a conformant caller discards an unsigned response). go shipped five of
  exactly these and named the cause: *"no existing check sent those frames over plain."*
  **What to do: put the rule at the ONE seam and gate the seam.**
  `tests/unit/test_every_response_is_signed_3a.py` walks `peer.py`'s AST for a
  `send_envelope` call mentioning `response` outside `_send_locked` — **plus a second row
  asserting the seam still CALLS the signer**, because the first is satisfiable by deleting
  the signing. ⚠ That second row was itself wrong first time: `ast.dump` over the function
  body matches the function-local `from … import sign_response_envelope`, so a seam that
  imported the helper and called something else read clean. **Look for a Call node, not a
  name.** Measured, both ways.

- **AN ORDERING STEP THAT SITS BETWEEN TWO STEPS OF ONE FUNCTION CANNOT BE APPLIED TO THAT
  FUNCTION'S RESULT.** *Candidate, 2026-10-15.* §5.2's order puts the author's deadline
  after the **signature** step and before the **chain** step; both live inside
  `verify_request_integrity`. Checking the deadline on the returned
  `VerificationResult` therefore puts `capability_denied` ahead of `request_expired` — the
  order inverted — and it looks right at the call site, where the two reads are adjacent
  lines. `author_deadline` is now a parameter of the function that owns the order, invoked at
  the boundary. **Caught by our own row before it left the seat**
  (`test_expired_and_outside_its_capability_answers_request_expired`), which is why that row
  presents a capability whose **grantee is another identity** rather than a path that happens
  to be out of scope: this peer's default policy covers almost everything, and a "denied"
  request that is actually permitted makes an ordering row pass vacuously.

- **`entity_sdk`'s §16.1 MUST list is COMPLETE, and `register_handler` is where the detail
  lives.** *Moved out of `AGENTS.md` 2026-10-15, under its own rule: "would a newcomer need
  this before their first change?" — no; "only when they hit the thing it describes?" — yes.*
  `entity_sdk/handlers.py` carries §11.6's contract: the **four §11.6.1 paired writes in
  order**; the collision check on **both** sides before any write; §11.6.2's handle
  (idempotent close, `async with`, and **no finalizer at all** — §11.6.2 forbids relying on
  GC, and *a cleanup that only sometimes runs is worse than one that never does*); §11.6.4
  compensation with types exempt; and §12.5's four code strings as constants.
  **§11.6.9 service-owning handlers is deliberately unbuilt**: §16.1's MUST line does not
  name it, §11.6.9 says to prove the contract on a new extension first, and publishing its
  two type definitions **with no producer** would manufacture the type-census divergence
  §6a.9.3 warns about — which is the same class
  `tests/unit/test_a_published_type_matches_the_wire.py` now gates from the other direction.
  ⚠ **The dispatch index is not public surface** (§11.6 MUST NOT): `EntityClient` holds its
  peer privately, `HandlerRegistration` is the only way back out, and **a test asserts the
  public names** — because *"we didn't add an accessor"* is exactly what a later convenience
  method erases.

- ⭐⭐ **A RELEASE THAT MATCHES NOTHING READS EXACTLY LIKE A RELEASE THAT WORKED.**
  *2026-10-29, extension companion item 6. Enforcement point:
  `tests/unit/test_every_retention_names_the_event_that_ends_it.py` — a structural gate, plus
  `_chain_proof.effect_at`, which normalizes the path.*
  A retention's two halves live in **two operations**, which take their path from two different
  places: an install's resource target and an uninstall's. A peer-relative spelling at one end
  and an absolute one at the other produces a retention that is created and never released,
  and **nothing observable fails** — no error, no wrong answer, just a store that grows for the
  peer's lifetime. So the path goes through one normalizing constructor, and the gate requires
  every `kind` in use to be *declared* (a sixth kind with no release otherwise slips past every
  check keyed to a name the file already knows).
  ⚠ **Keyed by EFFECT, never counted.** A count cannot tell a re-install from a second keeper,
  so the first release would unhold a link a live subscription still needs; and a double
  release would under-count and unhold one still in use. *"A link two effects retain stays held
  until both end."*
  ⚠ **A spanning retention must release in a `finally`.** Two sites retain a statement, keep
  its signature, bind the statement, release — because `keep` refuses an unheld target and the
  statement is deliberately bound *after*. If the keep raises, a release outside `finally`
  leaves the statement held forever, on the one path nobody exercises.
  ⭐ **And declare the kinds that have NO end here, with the reason.** Three do
  (`capability-policy`, `inbox`, `held-capability`): an unlisted kind and a missed one are
  indistinguishable from that file, and the one with no sweeper is a row so the next person to
  write one finds the retention waiting rather than discovering it.

- ⭐ **A LOCAL-ONLY DISPATCH MARK IS A CONTEXT FIELD, ORed TWICE — NEVER A `ContextVar`.**
  *2026-12-08, post-0.8.4 core `-I` (`open_connection_only`). Enforcement point:
  `tests/unit/test_open_connection_only_post_0_8_4_i.py` (`TestTheContextCarriesTheMark`) and the
  live rows in `tests/integration/test_open_connection_only_post_0_8_4_i.py`, each red under its
  mutation.*
  A `ContextVar` reaches every sub-dispatch with no plumbing, and that is the defect: asyncio copies
  the context into every task a handler spawns, so a subscription delivery or a continuation firing
  later — which `-I` §2 item 4 says *starts its own context* — would inherit a mark that is not
  theirs. So the mark is `HandlerContext.open_connection_only`, threaded through
  `_dispatch_local_execute` and read at every dial site (`_remote_execute`, the PD-2 credential
  fetch, RELAY's terminal hop, `ensure_connected`). It is ORed in **twice** — the dispatcher closure
  carries its context's mark, and every `execute*` passes the field — because a context copied with
  `dataclasses.replace` keeps the old closure, and a mark carried only by the closure would be lost
  on the copy. **Count the dial sites before you trust the guard:** the PD-2 credential fetch dials
  *before* `_remote_execute`, and a guard only there leaves it open (the sub-dispatch row stayed
  green with `_remote_execute`'s guard mutated away, because the fetch's own guard held it).

- **AN IN-PROCESS REFUSAL'S CODE NEVER REACHED AN SDK CALLER.** *2026-12-08. Enforcement point:
  `tests/unit/test_open_connection_only_post_0_8_4_i.py::TestTheSdkSurface::test_an_in_process_refusal_reaches_the_caller_with_its_code`.*
  `EntityClient._raw` built its §12 exception from `response.result` alone, and an in-process
  refusal carries its code in `ExecuteResult.code` with no result body, so a local client raised the
  right status with `code=None` (and every `503` as `HandlerUndeclared`). §12.3 forbids collapsing
  errors into one type, and the code is what tells a caller which remedy it needs. `_raw` now passes
  `code` and `error` as the fallback, and a `(status, code)` map picks the class before the status
  map does.

- ⚠ **A CATCH-ALL HANDLER CAN SERVE A REGISTERED HANDLER'S PATH, AND THEN THAT HANDLER'S GRANT IS NEVER READ.**
  *2026-12-10, conformance finding 7. Enforcement point:
  `tests/integration/test_a_registered_handler_under_a_revoked_token_is_403_before_501.py`, including its check that no
  built-in manifest loses the shorter-prefix handler that runs it.*
  `Peer._resolve_handler` found the registered `local/cnf-{n}` with no body and fell through to the `*` storage
  handler, which answered `501` under its own pattern, so a handler grant whose `minted_under` was revoked answered as
  an unsupported operation. **The order was not wrong; the resolution was.** A pattern with a grant bound at it is
  installed, and resolves there (`_handler_is_installed`). Still open: a handler with a declared scope and no grant is
  served by `*` (`501` where §6.8 item 1 says `403`), held as a strict xfail because closing it changes what
  `system/signaling` answers on a non-node peer.
