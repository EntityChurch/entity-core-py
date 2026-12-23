# Tests, fixtures, mutation and what a green suite does not prove

**When to open this:** Open this when writing a test for a rule, building a probe, or reading a result you are about to cite.

The mutation discipline and its failure modes, fixtures that cannot discriminate what they claim to, controls, skips that read as passes, and the several ways a suite can be green about the wrong thing.

> These entries were moved verbatim out of `AGENTS.md`. Each is a finding with a
> mechanism and, where one exists, a named enforcement point. An entry that could
> become a check should become one — and then it leaves this file.

---

- ⛔ **AN IN-PROCESS ROW THAT SETS A CONTEXT FIELD BY HAND PROVES NOTHING ABOUT THE ROAD THAT FILLS IT. WHEN A RULE
  READS A FIELD DISPATCH DERIVES, DRIVE IT THROUGH THE REGISTRATION ROAD A WIRE CLIENT USES.**
  *2026-12-21, go `-21-q` G-21q-1. Enforcement point:
  `tests/integration/test_c_row_70_caller_behalf_serve_bound_on_the_wire.py`.*
  `test_c_row_70_entity_native_caller_behalf_serve_bound.py` set `ctx.serve_bound_grants = max_scope` itself and passed.
  On the wire, `system/handler:register` stores `max_scope` on the tree entity and `_resolve_handler` synthesizes a
  `RegisteredHandler` from it, and that object dropped the field, so the ceiling was the grant. go's wire row found it
  on its first run. **And a fix in the first layer exposed a second one, which the first had hidden:** with the ceiling
  equal to the grant, applying it to the handler's own reads was G ∩ G = G. Run the wire row after each layer.

- ⛔ **AN ABSENCE ASSERTED WHERE NOTHING WRITES ANY MORE PASSES FOREVER. WHEN A STORE OR A PATH RETIRES, DELETE ITS
  PATH HELPER FIRST, SO EVERY ROW THAT READS IT FAILS TO IMPORT AND HAS TO BE RE-READ.**
  *2026-12-21, the REVISION 4.0 sweep. Enforcement point: the deleted helper (`_conflict_path`); no check.*
  `test_revision_3_19_rows.py` asserted *"no conflict entity"* as `_live(_conflict_path(ph, "p")) is None`, and
  `test_revision_3_21_rows.py`'s `_conflict()` read the same place. Under the per-file merge nothing writes the
  peer-local store at all, so both were green whatever the merge did. They surfaced only because the sweep deleted
  `_conflict_path` once nothing in `packages/` used it. A negative assertion names a place; check that something
  still writes there, or the row is a constant.

- ⛔ **A ROW THAT READS A SIBLING'S SPEC GOES RED LOCALLY THE DAY THE SPEC FOLDS, AND `make test` NEVER SEES IT.**
  *2026-12-21. Enforcement point: none; procedure — after an inbound fold, run `uv run pytest tests/conformance/`
  locally before anything else.* `tests/conformance/test_revision_types_match_the_spec.py` skips in the container
  (it cannot see the sibling) and went red locally when REVISION 4.0 folded on 12-19, finding two published types
  (`conflict`, `entry`) that no longer said what the merge wrote. Two sessions cited the container's green. The
  runtime skip is right (see BUILD-TOOLCHAIN); it means the local run is the only one that measures these rows.

- ⛔ **A MUTATION WHOSE PATTERN MATCHES TWICE IS TWO MUTATIONS. COUNT THE SITES, AND EACH ONE MUST TURN SOMETHING RED.**
  *2026-12-19. Enforcement point: none (procedure); the gap it found is `TestAskedMergeUnbindsCopies`.*
  The copies mutation of own resolution was a `sed` on `unbind.extend(c for c in u.members …)`. The line exists twice,
  in `own_resolutions` and in `asked_merge`, and the `sed` changed both. Only the own-resolution row went red: **no
  row anywhere checked that an asked merge unbinds the kept copies it closes** (776 revision tests green with the
  marker bound there). Before applying a mutation, `grep -c` its pattern. If it is more than 1, either narrow it, or
  keep it and read the result per site: a site that turns nothing red is an unguarded rule.

- ⛔ **A STUB INSIDE A SWALLOWING `except` FAILS AS A SILENT "NO". A CALLABLE INSTANCE SET ON A CLASS IS NOT BOUND.**
  *2026-12-19. Enforcement point: the `_Handler` docstring in `tests/unit/test_revision_perfile_rows.py`; no check.*
  `monkeypatch.setattr(HandlerContext, "execute_with_capability", handler)` with `handler` an instance whose
  `__call__(self, _ctx, uri, …)` expected the context: an instance on a class is not a descriptor, so it got the
  arguments shifted by one and raised. `_dispatch_merge_handler` catches every exception as *the handler did not
  resolve*, so the row read as *py never dispatches* rather than as *the stub is broken*. When a stub is reached
  through a swallowing `except`, assert it was **called** before asserting what it returned, and trace a
  surprising "never called" to the stub first.

- ⛔ **A REMOTE THAT SENDS MORE THAN THE MINIMUM HIDES A RECEIVER THAT FETCHES LESS THAN IT MUST. DRIVE A RECEIVER
  AGAINST A REMOTE THAT SENDS ONLY WHAT THE SPEC PROMISES.**
  *2026-12-18. Enforcement point: `tests/unit/test_revision_perfile_rows.py::TestADeepenFetchesTheTrees`, its remote
  `entries_only` (red with the fix reverted, at both builds).*
  A deepening `pull` admitted the versions it brought by their entries and never fetched their trees: the admission
  walk counted the unheld parent a remote pointer names as history and stopped there. Every in-process pull row used
  a py responder as the remote, and py's `fetch` page ships each small tree whole in `included`, so the trees arrived
  anyway and every row was green. go's scripted remote ships version entries alone; against it the per-file build's
  pull answered `502 incomplete_walk`, and the default build silently held versions with no tree. When a row's
  remote is our own responder, it measures the pair, not the receiver.

- ⛔ **A DESTRUCTIVE BRANCH NO ROW DRIVES IS A BRANCH NOBODY KNOWS.**
  *2026-12-15. Enforcement point: `tests/unit/test_host_filesystem_disk_state.py` (red with the unlink restored).*
  py's reverse delete unlinked whatever file sat at a path a remote tree delete named, for every version of
  `local/files`. No row ever drove a tree delete through to the disk; the one reverse-delete test read the function's
  source for its path resolver. HOST-FILESYSTEM §5.4 forbids exactly that (*a deletion from elsewhere never unlinks*),
  and it went unnoticed because nothing exercised it. Before trusting a handler's destructive road, find the row that
  drives it end to end; if there is none, that is the first row to write.
  **Second shape, 2026-12-19 — a promotion candidate.** `PfWalk.own_resolutions` (per-file §9.3) was ported from go
  with no row here at all: no test in the tree reached it. go then fixed its own copy of three defects (writes
  counted for entities, the marker bound at kept copies, a handler-only gate), and py kept all three until go's wire
  row `rev_pf_own_entry_resolves` failed here. A port inherits the source's defects and none of its later fixes,
  and with no row at home nothing says so. Enforcement point: `TestOwnEntryResolves`,
  `TestOwnHandlerCountsEntities`, `TestOwnResolutionUnbindsCopies` (each red against the port). **When you port a
  function, port or write the row that drives it in the same commit.**

- ⚠ **A MUTATION APPLIED IN THE SAME SECOND AS THE RESTORE BEFORE IT CAN RUN THE OLD BYTECODE AND READ GREEN. RE-RUN
  A GREEN MUTATION BEFORE CONCLUDING THE ROW HAS NO TEETH.**
  *2026-12-13 (b). Enforcement point: none mechanical; the candidate is a mutation helper that touches the file's mtime
  forward or runs with `PYTHONDONTWRITEBYTECODE=1`.*
  Two mutations of `continuation.py` ran back to back: restore from backup, then a scripted edit, then pytest. The
  second read `2 passed`. Re-applied alone, the same mutation was red. CPython validates a `.pyc` by source mtime
  (whole seconds) and size, so an edit landing in the second the previous version was compiled can be read as
  unchanged. A green mutation is a claim that the row cannot see the defect: run it once more before writing that
  down.

- ⛔ **A STUBBED REMOTE SKIPS YOUR OWN OUTBOUND GATE. A HANDLER THAT DISPATCHES TO ANOTHER PEER NEEDS ONE ROW THAT GOES
  THROUGH THE REAL DISPATCHER.**
  *2026-12-13, FOLLOWING §17. Enforcement point: `tests/integration/test_revision_declares_its_outbound_fetch_17.py`.
  Candidate gate, not built: every handler whose grant needs `peers` has a real-dispatcher row.* REVISION's grant named
  no `peers`, so py's own gate refused every `pull` `403` before the remote was asked anything. That cost twelve REVISION
  rows NOT MEASURED in the gate and one FAIL. Every py `pull` test replaced `ctx._execute_dispatcher` with a stub that
  called the remote's handler directly, and the stub *is* where the outbound gate runs. The discriminating row needed
  one peer only: a `pull` from an unreachable remote answers the transport's `503` when the gate lets it leave, and py's
  own `403` when it does not.

- ⛔ **A ROW AT A DEGENERATE INPUT CANNOT TELL TWO READINGS APART. EVERY LOOKUP ROW RAN AT PREFIX `""`, WHERE
  `prefix + path` IS `path`.**
  *2026-12-13, REVISION §5.1. Enforcement point: `test_the_pattern_matches_the_trie_relative_path_under_any_prefix` and
  the deletion row's prefix arm in `tests/unit/test_revision_extension.py`.* py matched a merge-config pattern against
  `prefix + path`; §5.1 says the trie-relative path. Nine rows pinned the lookup, all at prefix `""`, so a peer-local
  config fired at no real prefix and nothing failed until go's REV-RULE-FROM-BASE control merged two different configs
  to one hash. **Before trusting a row, ask which value of each input makes two candidate readings agree, and drive one
  that does not.**

- ⚠ **A ROW MUST SHOW IT TOOK THE ROAD IT NAMES. PY'S FIRST DEEPEN ROWS PASSED WITHOUT A DEEPEN.**
  *2026-12-13, FOLLOWING §13.2. Enforcement point: `TestPullDeepens` in `tests/unit/test_revision_merge_base_r3.py`
  asserts the two fetches, their order and their members.* With `depth: 1` the stub remote answered `has_more`, so H-12
  read every page and the original transfer already held the parent. The "incomplete walk" rows were failing H-12's
  page, not the deepen, and the `since` assertion passed because the follower had no `since` to leak. Two fixes: end
  the first page the way the gate's scripted remote does (`has_more: false`), and give the input under test a value it
  could wrongly carry. **The same session's rule-record rows compared against a "reference" merge whose own record
  changed the base. That changed both head hashes, so the reference's "local" was the other side.** Read each answer
  against its own inputs. **Second shape, 2026-12-16 (the host/filesystem watcher):** §5.4's *"the watcher binds it
  again"* row passed with `requeue` deleted. The disk edit's own inotify event re-bound the file, so the row never
  took the reverse delete's road. Isolated by a deaf watcher (its reader removed before the edit), it went red. The
  same session's evidence guard (`_gone`'s *seen on this disk*) had **no** row at all until its mutation stayed green.
  ⭐ **Promotion candidate (second shape): mutate each new guard once and see its row go red before citing it.**
  Enforcement point, not mechanical yet: a mutation table in the commit message, as the watcher's two commits carry.

- ⛔ **A CENSUS THAT FINDS NOTHING PASSES. EVERY CENSUS NEEDS A FLOOR THAT IT STILL SEES THE SITES IT KNOWS.**
  *2026-12-09. Enforcement point: a live-floor row in `test_k_nonce.py`, `test_generic_400_code_is_invalid_request.py`,
  `test_connect_protocols_intersection_4_5.py` and `test_row64_no_check_reads_the_propagated_capability.py`. Candidate
  gate, not built: a census row with no floor fails.* Three censuses had none. When one was added, `k_nonce` failed on
  its first run, and the failure was real: row 64 had moved a token construction into a nested function built through
  `Entity as _Entity`, the census matched the name `Entity` alone, and its innermost-function filter was inverted so
  that no pair satisfied it. It had been blind to the site and green. **A census matching a name is blind to an import
  alias.** Planting a violation proves a census can see one kind of site; only a floor proves it still sees the tree.
  Read `packages/` through `tests/source_index.py` (`source_ast`, `source_nodes`, `cached_walk`): 27 censuses each
  parsing every file cost about 56 s a run.

- **A CLOCK GAP BETWEEN TWO READS IN ONE CALL IS DETERMINISTIC UNDER A CLOCK THAT ADVANCES ON EVERY READ.**
  *2026-12-09, core `-N`. Example: `_SteppingClock` in `tests/integration/test_n_caveat_mint_rows.py`.* go found its
  handshake token outliving its policy entry by a millisecond in two gate passes of four; py had the same order in
  `renew` and the dialer. A clock that steps 1 ms per read fails the old order every run, with no sleep. And a test that
  sorts keys tests the sort: TK-2 compared `sorted(keys)` with a byte sort and never reached a trie bucket, so an NFC
  in-bucket sort passed it. Only keys forced into one bucket (go's `"f48"`) test bucket order.

- ⚠ **A "REFUSED AND CHANGES NOTHING" ROW MUST DRIVE EVERY OPTIONAL INPUT THAT WRITES. THE ONE IT OMITS IS THE ONE THAT
  WRITES FIRST.**
  *2026-12-08, `NET-OPEN-ONLY-7`. Enforcement point: none mechanical; the instance is
  `TestMaintainPeerUnderTheMark::test_with_an_address_it_still_changes_nothing`.*
  py's row for a marked `maintain-peer` with no session asserted `503`, no dial and no status write, and passed. It
  named no `address`. With one, the handler published the address as a transport profile (a tree write) **before** it
  consulted the mark, then refused. go had the same order and found it the same day. A refusal row's "nothing changed"
  is only as wide as the inputs it sent: **list the request's optional members that cause a write, and send each.**

- ⛔ **A REACTIVE TEST THAT ASSERTS "THE RESULT PATH IS BOUND" PASSES ON A FROZEN SUBGRAPH: THE FREEZE WRITES ITS
  ERROR TO THE SAME PATH. ASSERT THE VALUE. AND TO FIND EVERY TEST A NEW REFUSAL REACHES, PROBE THE BRANCH.**
  *2026-12-08, the compute re-evaluation verification (go `-07-j` row 8). Enforcement point:
  `TestReactiveReEvaluation::test_reactive_updates_on_dependency_change` in `tests/test_compute.py` now asserts the
  re-evaluated entity's hash.* Once `_re_evaluate` verified its installation token, every fixture that installed
  under an unsigned mock capability froze at the first change. Two rows went red. **The test named for this exact
  behaviour stayed green**: it asserted only `et.get(result_path) is not None`, and `installation_grant_invalid` is
  written there. A full-suite run could not show it. What showed it was a probe: write `PYTEST_CURRENT_TEST` to a
  file in `~/.cache/scratch/` from inside the new branch, run the suite, read the list (4 tests; restore the file
  before anything else edits it). **When you add a refusal, ask which green tests now reach it, not only which went
  red.**

- ⛔ **A ROW THAT EDITS A FRAME'S ROOT AND DROPS ITS `content_hash` MEASURES THE DECODE BOUNDARY, NOT ITS RULE.**
  *2026-12-02, `-42-A` DRAFT 6 (go `-02-f`). Enforcement point: `_rehashed` in
  `tests/integration/test_before_establishment_42a.py`, whose P3-a and step 1a rows each go red with their fix put
  back.* To mistype one member, two new rows copied the root, set the member and popped `content_hash`. The peer then
  refused the frame at decode for the missing hash, and before establishment that is a close with no byte, so the P3-a
  row ("ends with no byte") passed with the P3-a fix removed. The step 1a row passed for the same reason through the
  decode arm. **Re-hash the edited root (`Entity(...).to_dict()`), and run the mutation before you trust the row.**
  Here the mutation found it. A green row was not enough.
- ⭐ **`read_raw_frame` CANNOT SEE A `CLOSE`, SO A "NO BYTE" ROW BUILT ON IT PASSES A PEER THAT SENDS ONE.**
  *2026-12-01, conformance `-28-f` (`CORE-CLOSE-FRAME-BOUNDARY-1`, `CORE-TRANSPORT-MALFORMED-1`). Enforcement point:
  the two rows in `test_preadmission_refusal_4_11.py` now read `session.stream._reader.read()` to EOF and assert
  `b""`.* `tests/session_helpers.py`'s `read_raw_frame` returns `None` for a `CLOSE`, an EOF and any exception
  alike, so `test_a_close_mid_frame_is_refused_with_no_byte` was green at `1bb1230` while the peer sent a 19-byte
  `CLOSE` — the conformance seat's independent suite saw it, and go's oracle passed it too (conformance `-28-g`).
  **A row about *no byte* reads bytes**: raw to EOF, `== b""`. Neither tightened row was run against the
  pre-`bd90f92` code, so neither is mutation-verified.
- ⛔ **A "NO BYTE" ROW THAT READS WITH `session.recv()` CANNOT SEE A `CLOSE`: IT RAISES ON A CLOSE AND ON A BARE END
  ALIKE. COUNT THE RAW BYTES UNTIL EOF.**
  *2026-11-30, go `-29-c` §4 and `-30-d` G1. Enforcement point: `_bytes_until_eof` in
  `tests/integration/test_connect.py` and its two pre-establishment rows, red with the `finally` gate removed.*
  Every "no byte" arm in `Peer._handle_connection` logged *"§4.0: no byte is sent"* and then `break`, and the loop's
  `finally` sent a protected `CLOSE` (19 bytes) on every exit. Our row asserted `pytest.raises(..., session.recv())`
  and stayed green; go's row read raw TCP and saw the 19 bytes on six rows. **A row about the absence of output must
  read the transport, not a decoder that treats the thing you forbid as one more way to end.**


- ⚠ **A REPEATING PAYLOAD IS ONE CHUNK. A BLOB OF `bytes(range(256)) * 32` AT 1 KiB CHUNKS HAS ONE DISTINCT CHUNK, AND A
  ROW ABOUT HOW MANY ROUNDS A FETCH TAKES MEASURES NOTHING.**
  *2026-11-26, the deferred rollout's step 1. Enforcement point: `_distinct_chunks()` in
  `tests/unit/test_content_ensure_closure.py`, and the row's own guard (`len(call_log) > 2`, *"the responder never
  deferred"*).*
  Content addressing deduplicates: eight identical chunks are one hash, the closure is two entities, and a deferring
  responder has nothing to defer. The row passed its reassembly assertion and failed only its *did this measure
  anything* guard. **Build fixture payloads whose chunks differ** (a hash per chunk), and give every row about
  progress or batching a guard that fails when the mechanism under test never ran.


- ⛔ **SEED A ROW'S STARTING STATE THE WAY THE WIRE ROW DOES. A FIXTURE THAT WRITES THE DISK DIRECTLY SKIPS THE GUARD THE
  HANDLER'S OWN WRITE ARMS.**
  *2026-11-25, go's CS-3 at py. Enforcement point:
  `tests/unit/test_local_files_reverse_write_chunk_size_is_a_claim.py::test_cs_3_as_the_wire_row_drives_it_a_remote_write_just_after_a_local_save_lands`.*
  py's CS-3 unit rows were green. The wire row was red: it seeds B with the handler's `write` and polls with `read`, and
  each of those armed the recent-write tracker, which then dropped the remote write of B′ for five seconds with no
  refire. The unit rows seeded B with `path.write_bytes`, so the tracker never ran. **Before calling a unit row the wire
  row's twin, diff the two setups, not the two assertions.**

- ⭐ **A HANDLER HARNESS CANNOT SEE A HOLE WHOSE GATE IS THE DISPATCHER. DRIVE `_dispatch_local_execute` FOR IT.**
  *2026-11-25, `-M` Amendment 1 (`2221f45`). Enforcement point: the dispatch-level row
  `TestTheRootWildcardAtDispatch` in `tests/integration/test_m_peer_wildcard_overlaps_the_peer_it_stands_for.py`.*
  The first subscribe row for `/*` except `/*/secret/*` used `tests/subscription_harness.py`, which calls
  `subscription_handler` directly. It stayed **red with the fix in**: without `include_payload`, `subscribe` does no
  resource check of its own, because §5.2's check at dispatch is its gate, and the harness skips dispatch. A row like
  that is red for the wrong reason before the fix and green for the wrong reason after it. **Before writing a row,
  name the function that refuses**, then drive the seam that calls it: a probe sink under
  `peer._dispatch_local_execute(..., resource_targets=[…])` records the dispatcher's own verdict.

- ⭐ **A FIX'S ROW HAS TO OBSERVE WHAT THE FAILING CHECK OBSERVES. ONE THAT STOPS AT A STATE THE CHECK NEVER READS
  CAN PASS WHILE THE CHECK STILL FAILS.**
  *2026-11-24, `c7014c4`. Enforcement point:
  `tests/integration/test_set_resolver_config_at_a_sha384_home.py::test_get_reads_back_the_config_under_the_hash_it_was_written_with`.*
  `19de9a6` fixed C1's `v15_dispatch_config_refused`, which failed with `400` at `set-resolver-config`. Its row
  asserted the stored binding, and that was right. The validator's next step, row (f), reads the config back
  through `get-resolver-config`, which rebuilt the result from `{type, data}` under the home format. The check
  still failed, one step later. Neither the row nor last session's notes saw it, because nobody re-ran C1 on the fix
  (it was "started and stopped"). **Before writing a fix's row, read the failing check to its last assertion, and
  assert the value it compares, through the surface it reads.** Then re-run that check. A bisect or a local row
  shows that the first failure moved, not that the check passes.

- ⭐ **A ROW THAT STAYS GREEN WITH ITS FIX REVERTED IS DELETED, AND THE REASON GOES WHERE THE ROW WOULD HAVE BEEN.**
  *2026-11-24, G-24a-2. Enforcement point: the habit of reverting each fix once against its row before committing.
  `test_a_peer_builds_only_on_a_root_it_computed.py`'s docstring says why auto-version has no row.*
  A row for *"a planted tracked root never becomes a version"* passed with auto-version reading the raw binding again.
  Auto-version is armed only by a tracking config, and the tracker's hook runs first and has already repaired the plant,
  so no in-process input tells the two reads apart. **The row was deleted rather than kept as decoration**, and the
  code comment says the read is defense in depth.
  ⚠ **The same round found a stub that had raised on every call for months**: `ExecuteResult(ok=True, …)` in
  `test_subscription_delivery_class_h.py`. `ok` is derived from the status, so the constructor rejected it after the
  delivery was recorded, and the engine's `except` swallowed it. It surfaced only when a raised delivery started binding
  a marker. A stub that raises "after the interesting part" passes every row that reads the interesting part.

- ⭐ **A FIXTURE THAT BORROWS A PRODUCTION WALKER INHERITS ITS TOLERANCE. TIGHTEN THE WALKER AND ROWS ABOUT SOMETHING
  ELSE GO RED, SO STATE THE BORROWED PURPOSE AT THE CALL.**
  *2026-11-22, SA-PY-135. Enforcement point: `tests/trie_envelopes.py` calls `collect_trie_entities_except` with
  `serves=lambda _h: False`, i.e. nodes only.*
  Making the bundle collector fail on an unheld leaf reddened **35 rows** across the companion and identity suites, and
  none of them was about bundles. `snapshot_envelope` used the collector to gather trie **nodes** from a scratch store
  that never held the leaves, because they ride in `carried`. That worked only because a missing leaf used to be
  skipped. ⚠ **Bisect a mass red to the shared helper before reading any one row**: every traceback ran through
  `trie_envelopes.py:27`. ⚠ **Run it in a worktree outside the sibling layout and 25 rows skip**, the sibling-vector
  ones. That is the location, not the change: compare against base `dev` in the same worktree.

- ⭐⭐ **A FIXTURE THAT REACHES ITS STATE THROUGH A DEFECT GOES RED WHEN THE DEFECT IS FIXED — AND THE
  FIX IS A HISTORY THE TEXT ALLOWS, NOT A WEAKER ASSERTION.**
  *2026-11-10 (cut F, repair set §7.11). Enforcement point: the precondition asserts in
  `tests/integration/test_companion_draft18_identity.py::TestACapEffectWaitsForTheFixedPoint` and
  `tests/integration/test_identity_r80_cut_f.py::TestR80RecoveryEndsTheSupersededKey::test_a_contacts_recovery_ends_nothing_here`.*
  Cut F closed a hole where any quorum's controller cert was minted this peer's controller cap. One older row went
  red. **It needed that hole for its setup**: it gave key c a cap from **Q**'s cert while the reader trusted **Q0**,
  and its comment said so in plain words, *"they do NOT consult the anchor."* The obvious repair, a cap under Q0,
  made the reader an agent of c's identity, which changed the very verdict the row watches, and its own precondition
  assert caught that. **The repair that held was a history the landed text allows**: configure at Q (c is minted),
  then at Q0. A configure withdraws nothing already granted, so c keeps the cap and the reader anchors nothing of c's.
  ⭐ **The rule: when a fix turns a fixture red, ask how the fixture got its state before you ask what it asserts.**
  A comment that describes a mechanism as missing a check is a fixture standing on that gap.
  ⚠ **Fourth instance of *assert the adversarial input's preconditions*, same round.** The new negative row
  (*a contact's recovery ends no cap here*) first passed **with the anchor condition deleted**: the reader refused the
  recovery outright, so no effect ever ran. It now seeds the contact's publish, so that the recovery is **accepted**,
  and it asserts the 200 before asserting that nothing was marked. **A negative row about an effect has to prove the
  effect's road was open.** The mutation found it; reading the row had not.
  ⭐ **2026-11-22, the A-67 §14/§15 round: four more, in three shapes — a promotion candidate (§3).**
  *Enforcement points: `tests/subscription_harness.py` (`with_live_verdict`, `mint_caller_cap`,
  `build_harness`), `tests/unit/test_local_files_content_mode_admits_by_l.py`'s module docstring, and the
  `internal_scope=` on the three entity-native fixtures named in the COMPUTE Tier 1 commit.*
  ① **A fixture written beside the defect.** `resolve`'s `resolved_not_found` row reached that code only because
  the handler asked `resolved` before the conflict's existence; its rig had no conflict at all. ② **A harness
  that lies about the wire.** Load's new chain verification found that the subscription harness's caller never
  carried its capability's signature, the engine never held its own identity (a `Peer` does from init), and
  `with_live_verdict` planted a record whose subscriber was not its capability's grantee — three things no
  real peer or wire caller does, invisible until something verified. ③ **A fixture that runs as the peer's
  own act cannot see a per-principal rule.** Every LOCAL-FILES row ran with `caller_capability={}`, which -L
  does not judge, so a `write` copying any held blob was green for months; and three entity-native fixtures
  registered a handler with an EMPTY grant (S-15) and ran only because COMPUTE searched every binding.
  ⭐ **The shape across all four: the fixture held a privilege no real caller has** — a missing check, a
  better-formed request, the peer's own authority, a search. It is arch `-21-r` §8.1's cohort rule in local
  form: *a check run under a wildcard drives nothing*. **Before trusting a green row about a refusal, ask what
  authority the fixture is running under, and drive at least one row as a least-granted principal.**

- ⭐⭐ **"A LATER MINT IS DIFFERENT BYTES" IS TRUE ONLY ACROSS MILLISECONDS — AND WE ROUTED IT AS A
  PROPERTY OF THE SEAT.**
  *2026-11-09 (cut E, E-2). Enforcement point: the frozen-clock rows in
  `tests/integration/test_identity_r79_controller_cap_index.py` — `TestR79Lockout`,
  `TestR79OverRevocation`, `TestR79SelfRooted` (the `one_millisecond` fixture).*
  Our cut D packet told go and arch that go's re-mint lockout *"does not arise here"*,
  because our controller cap carries `created_at` = mint time. **It does arise, inside one
  millisecond**: with the clock frozen, a re-mint after a revocation reproduced the marked cap
  byte for byte (the lockout), and two records with the same terms minted **one** cap under
  two links (revoking either ended both). Both rows were red before the fix. The unfrozen
  in-process rows passed, and would have kept passing by timing.
  ⭐ **The rule: a timestamp is not an identity.** A claim that two entities differ because
  one field carries the time has to name the clock's resolution and survive two writes in
  one tick. **A row that compares two mints freezes the clock**, because a row that relies on
  the wall clock moving passes by timing, at the seats where it is most likely to fail.
  ⚠ go found the same edge from the other side: its in-process arm *"failed in some runs and
  passed in others"*. A flaky row about distinctness is that row telling you the tick matters.
  ⛔ **And the rows written for this lesson broke it in their own fixture.** Each caller's
  token was minted with `created_at = now − n`, so two tokens a millisecond apart could be
  the same bytes, which is one link, and the peer correctly reused the cap. Caught once in a
  full-suite run, never in the file alone. The fixture now pins its base time.

- ⭐⭐ **SECOND INSTANCE, DIFFERENT SHAPE — PROMOTION TO A DISCIPLINE IS OWED, AND IT NEEDS A MECHANICAL CHECK FIRST: A FIXTURE THAT SETS UP THE DURABLE STATE A BEHAVIOUR DEPENDS ON
  CANNOT TEST WHETHER THE BEHAVIOUR ESTABLISHES IT.**
  *2026-11-07, B-7. First instance: K-38 (`keep_callers_chain`'s docstring). Enforcement point: every row that drives a
  mint at a caller's request presents the caller's token in `included` only, and asserts
  `content_store.get(token) is None` before the call — `TestAWireCallersTokenIsKept` is the pattern.*
  B-7's in-process rows put the caller's token in the content store to build the fixture. The feature then read the
  record's `minted_under` from that same store and passed, while at a real peer the token arrives request-scoped
  (R-1), nobody kept it, and **every caller-requested record read as dead**. go's wire row caught it on its **control
  arm** (the live caller), exactly as K-38's rows did. Two instances, two features, one shape: the ladder says promote, and §3 says a discipline with no enforcement point does not count, so the owed step is a gate — e.g. one that fails a caller-request mint row whose token is in the store before the call.

- ⭐ **A WIRE ROW PORTED IN-PROCESS HAS TO CARRY EVERY PROPERTY OF ITS FIXTURE, AND A FAILING CONTROL ARM IS THE
  PORT'S FINDING BEFORE IT IS THE CODE'S.**
  *2026-11-09, cut D's D-1. Enforcement point: `tests/unit/test_identity_chain_is_walked_once.py`'s module note, which
  names the mode and why.*
  go's `identity_r77_…_middle_link…` was copied in-process with the chain built from this repo's usual `public`
  controller certs. Its **control arm** (Q's revocation of C2 is `authority_revoked`) failed, and the code was right: a
  public sub-controller cert is handle-bearing and names its own `attested`, which Q never certified, so Q is not this
  reader's anchor for it (§3.6, *the reader's own anchor*). go's rows use `internal`. **Read the row's fixture, not its
  declaration**: the declaration said *"C2, K1's cert for K2"*, and only the fixture said `ModeInternal`. A port that
  drops a property tests a different shape, and with no control arm it would have passed for the wrong reason.

- ⭐ **A ROW WHOSE SUBJECT KEY EQUALS A FIXTURE'S OWN KEY PASSES FOR THE FIXTURE'S REASON.**
  *2026-11-07, B-7. Enforcement point: the mutation check, which is what caught it.*
  `_world(seed)` created its first controller at `seed + 1`; the "late arriving" controller was also `seed + 1`, so it
  was the same key and the cap the row found was configure's own. The revoked row failed for a reason that looked like
  a code defect, and **its control passed vacuously**. Found by a debug assertion that the predicate saw the revocation
  (it did), which forced the question *"then who minted this?"*. ⚠ **Seeds in a helper are part of the fixture's
  namespace**: offset row seeds past every seed the helper takes.

- ⭐ **AN IN-PROCESS ROW THAT WRITES CONFIG IN A DIFFERENT ORDER FROM THE HANDLER CANNOT SEE AN ORDERING DEFECT.**
  *2026-11-07, B-4′. Enforcement point:
  `test_a_config_set_through_the_handler_runs_with_its_excludes`, which drives `revision:config` itself.*
  Every auto-version row wrote the revision config and then the tracking config. The handler writes them the other way
  round (§6.1's order), and auto-version armed on the tracking config, before the revision config existed, with no
  excludes. The cohort gate's first `/` row hung the peer. **Drive the operation, not its effects.**

- ⭐ **A DEFENCE GATED TWICE CANNOT BE MUTATION-CHECKED BY REMOVING ONE GATE — AND THE
  SPEC'S OWN ROW SHAPE MAY NOT REACH THE GATE AT ALL.**
  *Candidate, 2026-11-07 (T8, T-1b / E9). Enforcement point:
  `tests/integration/test_companion_draft12_quorum.py`
  `TestT1bARetiredSetCannotSignAsTheQuorum`, whose last row's docstring records both.*
  DRAFT 2 §5 shapes E9's row so that only the walk's kind filter excludes the junk statement
  (*"it attests U₂ … so it is excluded by the kind filter and not earlier by `attested`"*).
  **Here it IS excluded earlier**: the walk draws candidates from statements attesting
  Q, so mutating the filter left the row green. The seat-specific shape (attests Q, supersedes
  U₂) was green under the mutation too — because `_set_in_effect` is kind-keyed as well.
  **Only both gates removed turned it red.** So: (1) a cohort row's shape is written against
  one seat's candidate source; re-derive which check it reaches *here*. (2) When a
  single-gate mutation is inert, look for a second gate before concluding the row is
  toothless — then say which mutation it holds against.


- ⭐⭐ **A GATE KEYED TO A CALL SITE GOES RED ON A REFACTOR IT SHOULD NOT CARE ABOUT — AND A
  GATE THAT CRIES WOLF IS A GATE SOMEBODY DELETES.**
  *2026-11-05, `test_companion_draft13_quorum.py::test_the_merge_keeper_runs_with_no_suspension_point_before_it`.
  Enforcement point: that row, rewritten to follow the indirection.*
  The gate asserted, by AST, that `keep_arriving_signatures(` appears after the bind loop in
  `_handle_merge` with no `await` between them — the real property being *no reader can
  interleave between a write's last binding and its keep*. Repair set §7.3 (R-5) made `put` an
  arrival too, so the keeper and the convergence moved into a shared `_keep_and_converge`.
  **The property was untouched and the gate went red**, naming a violation that did not exist.
  ⭐ **The rewrite is the lesson: assert the PROPERTY through the indirection.** Caller's
  statement order to the shared call, then *"the callee is a plain `def` with no `await`
  anywhere in it"* — which is strictly stronger, covers both callers for free, and survives the
  next move.
  ⚠ **The tempting fix is to re-point the grep at the new call site**, and that keeps the
  fragility and silently stops covering the second caller. If a gate's subject is *"nothing can
  suspend here"*, say that; if it is *"this call is in this function"*, you have written down
  the implementation, not the rule.

- ⭐⭐ **A PASSING CONTROL EXONERATES EXACTLY WHAT IT SHARES WITH THE FAILING ARM — AND A
  SUGGESTIVE LOG LINE NEXT TO THE FAILURE WILL SPEND YOUR FIRST HOUR.**
  *2026-11-05, go's `P-G-05f-2` (`SA-PY-117`). Enforcement point: A1, and the trace order
  below.*
  go's row: `create_attestation` of Q's recovery answered `400 attestation_not_verified`;
  its **control**, a controller cert created the same way with the same carried signature,
  answered `200`. The control's passing proved the request shape, the keeper and the carried
  `included` were all fine — and that is *all* it proved. go's report also carried the log
  line that sat beside the `400`: *"quorum: member slot … voided by its own resolution"*,
  twice. **Neither we nor go diagnosed it, and it was not the defect**: the refusal was
  `lifecycle_applies` reading an optional field as required, two modules away from the quorum
  resolver.
  ⭐ **The rule: enumerate what the control actually shares with the failing arm, and look
  OUTSIDE that set first.** Here the two arms differed in exactly one thing — the statement's
  `kind` — so the kind-specific branch was the whole search space, and the resolver was never
  in it.
  ⚠ **A relayed log line is a symptom someone else did not diagnose**, which is a weaker
  signal than a symptom you reproduced. Reproduce first (A1: trace a value), then read logs.
  Our repro gave a different message — `old_handle_is_not_the_targets_attested` — and that
  message was the answer.

- ⭐⭐ **A FIXTURE THAT BINDS AN ENTITY IN-PROCESS AND CALLS IT AN ARRIVAL IS HOW A MISSING
  ARRIVAL PATH STAYS MISSING — AND OURS SAID SO IN A COMMENT FOR MONTHS.**
  *2026-11-05, `SA-PY-114`. Enforcement point:
  `tests/integration/test_companion_draft17_identity.py`, whose rows reach the convergence
  **through a real `system/tree:merge`** and nothing else.*
  `test_identity_v32.py`'s phase-2a row bound an unsigned cert with a bootstrap write under the
  comment *"simulating cross-peer arrival of an unsigned attestation"*, then invoked
  `:process_attestation` over it. It passed for years. **It was not an arrival at all** — it
  was a local bind plus an invoked operation, which is the one source §6.3 phase 2a does not
  apply to. When arch ruled that an invoked operation unbinds nothing, the row inverted and the
  real arrival path turned out never to have existed.
  ⭐ **The rule: a row that claims a SOURCE must produce that source.** If the row's name or
  its comment says *arriving*, *synced*, *remote* or *cross-peer*, the fixture has to go through
  the transport or the handler that produces it. A fixture may simulate *state*; it may not
  simulate *provenance*, because provenance is usually the thing under test.
  ⚠ The same word in a fixture comment is a load-bearing claim nobody checks. Grep your own
  fixtures for *simulating*, *as if*, and *equivalent to* — each is a place where a row's
  subject and its mechanism were allowed to diverge.

- ⭐ **A FIXTURE THAT WRITES SIGNATURES STRAIGHT INTO THE STORE NEVER EXERCISES THE KEEPER, SO
  EVERY KEEPER DEFECT IS INVISIBLE AND SILENT.**
  *2026-11-05, go's `ROUTING-2026-11-05-d` §2, reproduced here as two live defects.
  Enforcement point:
  `tests/integration/test_companion_draft17_identity.py::TestARotationsEntitledSignersAreEveryKeyItsTypeNames`
  asserts the entitled SET, which is the keeper's own answer rather than its effect.*
  go named it after its contact rows found three keeper defects at go: *"no in-process row
  could see them, because those rows wrote signatures straight into the store and so never
  exercised the keeper."* Two of the three were live here. A keeper that drops an entitled
  signature produces a statement that **verifies nowhere**, and the reader that needs it cannot
  tell *not kept* from *not signed*.
  ⭐ **The rule: for anything whose correctness depends on what a keeper kept, assert the
  entitled set directly, and have at least one row deliver the signature the way the wire
  delivers it** — carried in the request, kept by the operation, read back from the pointer.
  A row that pre-places the signature is testing the verifier and nothing else.

- ⭐⭐ **A FIXTURE THAT CONSTRUCTS ITS EXPECTATION THE WAY THE IMPLEMENTATION CONSTRUCTS ITS
  ANSWER CANNOT DISAGREE WITH IT — AND THAT IS HOW ONE NON-CONFORMANT FIELD SURVIVED SEVERAL
  ROUNDS AND THEN REDDENED EIGHT COHORT ROWS AT ONCE.**
  *2026-11-04, `revoke_attestation`'s authored shape. Enforcement point:
  `tests/integration/test_companion_draft16_identity.py::TestTheAuthoredRevocationIsTheSpecsShape`,
  whose fixtures are built from `EXTENSION-ATTESTATION` §4.4's literal and **not** from this
  repo's own helper.*
  Our `revoke_attestation` authored a revocation carrying `properties.target_cert`. §4.4 gives
  the entity as a literal and it has no such field. Every local row that touched a revocation
  built one with the **same helper the handler used**, so the fixture and the implementation
  agreed perfectly and the suite was green — while **every signature a conforming caller
  computes was over a hash this peer never authored.**
  ⛔ It surfaced only when companion item 52 made the authoring operation verify what it
  authors, and then it cost **eight rows in one cohort run**, five of them *downstream readers*
  correctly reporting a live certificate because the revocation was never bound. *Eight rows,
  eight apparent defects, one field.*
  ⭐ **The rule: for anything whose bytes cross a wire, write the fixture from the SPEC TEXT,
  not from the repo's builder.** A helper is the right tool for setting up state and the wrong
  one for stating an expectation about a shape. Where a round-trip is involved, assert the
  **hash the caller signed equals the hash the peer authored** — that one comparison catches
  the whole class, and we have asked the cohort for it as a check-set row (`SA-PY-113`).
  ⚠ **It also sharpens the standing claim that the unit suite is not the gate for anything
  protocol-facing.** Previous instances of that were about *readers*; this one is in the
  **authoring** half of a round-trip the local suite drives end to end, and the local suite
  cannot see it by construction.

- ⭐⭐ **A FIXTURE'S "THIS WOULD OTHERWISE SUCCEED" CONTROL HAS TO BE ASSERTED, NOT ASSUMED —
  THREE ROWS IN ONE ROUND WERE GREEN FOR A REASON THAT WAS NOT THE RULE.**
  *2026-11-04, DRAFT 15/16 round. Enforcement point: each of the three rows now carries the
  control, and the discovery method is the one below — plant the defect.*
  All three were written, passed on the first run, and **survived a planted defect of the exact
  rule they name.** Each had a different cause:
  - **The carried entity that "would verify" did not.** A row asserting *"params cannot smuggle
    a verdict"* carried an agent cert whose `attesting` was a bare key with no chain, so step
    5's walk refused it and a peer reading params would have refused too. Fixed by carrying a
    **top-level** cert (K-of-N, no chain walk) and asserting `identity_verify_cert(good)` is
    `True` in the fixture.
  - **A refusal arriving from the wrong rule.** A DRAFT 14 row asserting that a publish h did
    not sign seeds nothing used two **unlinked** first publishes, which item 41 makes a
    **fork** — so the seed was refused for forking, not for the missing signature. Fixed by
    linking the second publish so it is the head, leaving the signature as the only thing that
    can refuse it.
  - **A subject that is not observable here at all.** Item 51's *"a move to the current
    mode is a no-op"* cannot be seen here: phase 3 already guarded its unbind with `old_path
    != new_path`, and `EmitPathway.emit` suppresses the change event for a same-hash write at
    the same path. The row now **says so**, rather than reading as a driven rule.
  ⭐ **The method is the finding: plant the defect for every new row, one at a time, and
  require that it reddens THAT row.** Seventeen plants this round; three found rows that proved
  nothing. A row written from a correct reading of a correct rule is still a coin flip until
  something has made it fail.
  ⚠ **And a plant has to be the shape the code actually had.** The first attempt at a
  params-preference plant inserted the fallback *after* the 404 check, which the real
  implementation never did; it reddened nothing and was briefly reassuring.

- ⭐ **WHEN A RULE TURNS ON A CONTENT-HASH COMPARISON, THE FIXTURE MUST GRIND THE HASH AND
  ASSERT THE ORDER — OTHERWISE THE ROW IS A COIN THAT LANDS GREEN HALF THE TIME.**
  *2026-11-04, companion items 56 and 57, both traps relayed by arch and go before we built
  them. Enforcement point:
  `test_companion_draft16_identity.py::_fixture_with_rogue_cert_sorting_first` and
  `TestARecoveredTargetHoldsNothing::_recovered`, each asserting the comparison it depends on.*
  Item 56's attack needs the attacker's cert to sort **below** the genuine one (so an
  existential walk finds the attacker first); item 57's needs the recovery to sort **above**
  its target (so a lowest-hash tie-break would answer the ended key). In both cases a fixture
  that does not *force* the order passes against the planted defect roughly half the time, and
  the failure is invisible — the row is green, for the wrong reason, non-deterministically.
  **The grind is a loop over a free field** (a quorum's `name` salt, a signer seed) until the
  comparison holds, then an assertion that it does.
  ⭐ Both traps were **relayed to us before we wrote the rows** — arch named them in its §4 and
  go repeated them in its §3 — and both were worth their cost. *A relayed trap list is the
  cheapest defect prevention in this cohort*, and this is the second round running where it
  prevented a re-run rather than explaining one.

- ⭐⭐ **A HELPER WHOSE ONLY PURPOSE IS TO LET A TEST DO WHAT NO REAL CALLER CAN DO IS A SPEC
  DEFECT WITH A PASSING SUITE AROUND IT.**
  *2026-11-04, companion item 44 (DRAFT 14 round). Enforcement point: both helpers are
  **deleted**; `_require_path_matches` in `entity_handlers.quorum` now compares, and
  `tests/integration/test_companion_draft14_quorum.py::TestWhatAnOperationNames` drives the
  refusal.*
  `tests/unit/test_quorum.py` carried `_expected_update_path` and `_expected_publish_path`,
  which rebuilt the handler's `make_attestation` call **byte for byte** — properties in the
  handler's order, defaults included — so a row could pre-compute the derived **event** path
  and pass it as `resource_targets`. The first one's docstring said exactly what it was:
  *"mirror the handler's canonicalization to pre-compute the path callers must pass as
  resource_targets per SI-7/SI-22."*
  ⛔ **Companion item 44 then ruled that no caller can be asked to do that** — *"an operation's
  resource names a path the caller can compute before the call"* — and the resource for
  `:update`/`:publish` became the **quorum's** path. Five call sites were sending a path that
  is now `400 invalid_request`.
  ⚠ **The suite was green for rounds and the helpers are why.** They made an unbuildable
  contract satisfiable in-process, so nothing local could feel the problem; it took another
  implementation's gate (go's `quorum_update` row sent the event path too) and then an arch
  ruling. **The tell is in the helper's own existence:** a fixture that reimplements the
  handler's construction is asserting that the contract requires reimplementing the handler's
  construction. ⭐ **Ask of any such helper: could a real caller compute this?** If the answer
  is *only by copying the handler*, the finding is about the interface and not about the test.

- ⭐⭐ **AN ADVERSARIAL FIXTURE MUST SHARE THE VICTIM'S KEY, OR K-OF-N REFUSES IT BEFORE THE
  CHECK UNDER TEST RUNS AND THE PLANTED DEFECT SURVIVES.**
  *2026-11-04, companion item 46. Routed to us by go as a trap it hit first
  (`ROUTING-2026-11-03-g` §2). Enforcement point:
  `tests/integration/test_companion_draft14_quorum.py::test_a_publish_seeds_only_its_own_handle`,
  which asserts the hostile publish **verifies** before asserting it seeds nothing.*
  Item 46's check is *whose handle is this* — a comparison between the publishing quorum and
  the quorum whose cert attests the handle. go's first test for it built the hostile quorum with
  **a different signer key**, so the hostile recovery failed **K-of-N** first; the row passed,
  and go's planted defect in the comparison passed with it.
  **The fix is that Q and Qm share signer K and differ only in a name field**, so K-of-N is
  satisfied for both and the `whose` comparison is the only thing that can refuse. The row
  asserts `publish_verifies(hostile, …) is True` as a precondition, in the test, with a message
  saying why.
  ⚠ **This is the standing *adversarial input carries every property but the one under test*
  rule, in the shape it keeps arriving in** — the decoy-fixture finding of 2026-10-21 was the
  same thing about signatures (*"every decoy test planted a decoy that signed nothing, so the
  signature clause refused it before the question could come up"*). **Third instance, three
  different clauses.** The cheap enforcement is unchanged and is worth repeating: **assert the
  adversarial input's preconditions in the fixture**, so a row that stops discriminating fails
  rather than passes.

- ⭐ **A LEDGER THAT WRITES DOWN WHAT IT IS OWED GETS PAID.**
  *2026-11-04, companion item 47. Four entries retired to zero on the terms they were filed
  under: `identity_verification_failed`, `quorum_publish_validation_failed`,
  `quorum_update_validation_failed` (403) and `cap_issue_failed` (500).*
  Those entries sat in `test_undeclared_403_code_census.py`'s `UNDEFINED_CEILING` from
  2026-09-11 under a note saying what would close them: *"They are not synonyms. … §3.3's
  remedy for a specific-but-undeclared code is a table row in the owning extension."* Item 47
  is that row — it fixes IDENTITY's §6 table and rules everything outside it onto the status
  default — and the entries were discharged by reading the ruling against the note.
  ⭐ **The shape worth copying: the ledger entry named the ARRIVING EVENT that would retire
  it, not just the fact that something was outstanding.** A backlog item that says *"this is
  wrong"* waits forever; one that says *"this closes when the owning extension gets a table
  row"* is a thing a later session can match a ruling against. ⚠ And both censuses are monotone
  in **both** directions, so the retirement was forced rather than optional: the
  *"no ceiling overstates reality"* arm went red on the first run after the sweep.

- ⭐⭐ **TWO FIXTURE HELPERS DIFFERED IN ONE WALL-CLOCK FIELD, SO WHENEVER THEY LANDED IN THE
  SAME MILLISECOND THEY BUILT THE SAME ENTITY — AND THE ROW REPORTED A REPLACEMENT THAT DID
  NOT RELEASE.**
  *2026-11-03, `tests/integration/test_companion_draft13_quorum.py`. Enforcement point: the
  fixtures now stamp `_FIXED_CREATED_AT` and `_FIXED_CREATED_AT - 500`, explicit and
  different, with the reason in `_plain_caller`'s docstring.*
  **`_delegated_caller`'s root link `L` and `_plain_caller`'s token both stamped
  `int(time.time() * 1000) - 1_000` and differed in no other field.** Content addressing did
  the rest: same hash, so the *plain* chain **was** `[L]`, so `L` stayed held, so the row read
  *"item 3c: a replacement did not release"* — a convincing, specific, false defect.
  ⛔ **It passed alone and failed in the full suite, which is this class's signature.** The
  isolated run put the two calls in different milliseconds; a loaded suite put them in one.
  *A fixture that derives an identity from the clock is a fixture whose identity is a race* —
  and under content addressing "identity" means the hash, so the collision is total rather
  than partial.
  ⚠ **The remedy is not "add a nonce" but "make the two differ in the field under test".** The
  row's subject is *does the new chain contain `L`*, so `L` and the plain token must differ by
  construction, in a value the row names — not by whatever the clock happened to say.

- ⭐⭐ **A ROW THAT CANNOT DISCRIMINATE MAY BE REPORTING A DEFECT RATHER THAN A PROPERTY, AND WE
  RECORDED THE DEFECT AS A PROPERTY FOR A WHOLE ROUND.**
  *2026-11-03, companion item 43 / arch's §2b. Enforcement point:
  `test_companion_draft13_quorum.py::TestTheWalksVerifierDoesNotWalk::test_the_5_3_liveness_filter_now_fires_inside_a_quorum_chain`,
  plus the superseding note in the DRAFT 12 module's docstring.*
  **The DRAFT 12 cut declared `quorum_chain_of_three_walked_to_its_head` non-discriminating
  here, and gave a precise mechanism**: `is_attestation_live(U2)` asks whether a live
  *admissible* successor supersedes it, `default_admissible` is `verified_as_party`, that
  re-entered `current_signer_set` for the walk in progress, and the `_VERIFYING` guard fell
  back to the single-signature form against a **keyless** quorum. So no successor was ever
  admissible, `U2` was never *not* live, and §5.3's filter could not fire inside a quorum walk
  at all. We wrote that up as a limit of §5.3 and moved on.
  ⛔ **It was a py defect.** `verified_as_party` judged a quorum's **own** event over
  `current_signer_set`, which item 26 forbids — so `attestation:verify` and the walk gave two
  answers for one chain. With item 26's branch in place nothing re-enters,
  `is_attestation_live(U2)` is `False` on that exact chain, and the row discriminates. Arch
  predicted it in one line: *"after the fix, this row should discriminate at py."*
  ⭐ **The transferable tell: a re-entrancy guard that FIRES on a normal input is a defect
  report.** The guard existed for a recursion item 26 says never needed to happen. *If a
  correct answer requires a guard, suspect the call the guard is catching.* An honest
  non-discrimination note is still worth writing — but it is a hypothesis about your own code,
  and the next round should try to falsify it rather than cite it.

- ⭐⭐ **A ROW THAT PASSES UNDER THE MUTATION IT NAMES IS NOT EVIDENCE — AND TWO OF THE SIX
  ROWS A SIBLING ASKED US TO RUN WERE THAT, FOR TWO DIFFERENT REASONS.**
  *2026-11-02, building companion DRAFT 12 (go's S-42). Enforcement point: the **last column**
  of `tests/integration/test_companion_draft12_quorum.py`'s module docstring — every row
  carries *does it redden on the old code?*, measured by reverting each fix in turn, not
  reasoned about.*
  Both rows were green on arrival and both looked like coverage of a `[MUST]`:
  - **`quorum_chain_of_three_walked_to_its_head`** (item 32). Installing §5.3's landed
    live-only filter in the quorum walk changes **nothing** here. `is_attestation_live(U2)`
    asks whether a live *admissible* successor supersedes it, and `default_admissible` asks
    *"is U3 verified as Q's statement?"* — which re-enters `current_signer_set` for the walk
    already in progress, hits the re-entrancy guard, falls back to the single-signature form
    against a **keyless** quorum, and fails. So U3 is never admissible as a superseding
    statement, U2 is therefore never *not* live, and **the filter the row discriminates
    cannot fire inside a quorum walk at all.**
  - **`identity_configure_ignores_an_unverified_controller`** (item 36). Restoring the
    retired phase 3 leaves it green: phase 2's enumeration has applied identity's
    `admissible` since the previous cut, so the unsigned cert never reached phase 3 to be
    refused by it. The observable answer never changed here.
  ⛔ **The failure mode is specific and it is not "weak coverage".** It is *importing another
  seat's history as your own premise*. go's rows were written against go's code, where both
  mutations are live; relayed to us they arrive looking like our coverage of items 32 and 36,
  and a cross-impl report saying *"all six rows green"* then claims evidence nobody has.
  ⭐ **What to do instead, and it cost one command per fix:** revert the fix, re-run, record
  the result in the row's own docstring. Where a row does not discriminate, **say so and name
  the one that does** — item 32's discriminator here is
  `quorum_retired_set_cannot_roll_the_chain_back` (the branch pass-through, measured red),
  and item 36's are the source gate and the 403 census (both measured red). Then **route the
  observation**, because *your row cannot see this at my seat* is a finding about the row.

- ⭐⭐ **A FIXTURE WHOSE OWN PREMISE EXPIRES DURING THE SUITE REPORTS THE DEFECT IT WAS
  WRITTEN TO CATCH — AND ITS WINDOW WAS SHORTER THAN `make test`.**
  *2026-11-02. Enforcement point: the row stamps its clock **at call time** and uses an
  hour-wide window —
  `tests/unit/test_f98_a_dead_policy_entry_still_matches.py::test_a_live_entrys_expiry_caps_the_handshake_lifetime`.*
  `_NOW = int(time.time() * 1000)` at **module import**, and the entry written
  `expires_at=_NOW + 180_000`. The row passed on a 160 s run and failed on a 244 s one, with
  `assert 3600000 == 180000`.
  ⛔ **The mechanism is a half-injected clock.** The row passed `now_ms=_NOW` and its
  docstring claimed that kept it *"off the wall clock"* — but `now_ms` reaches only the
  **subtraction**. Whether the entry is *live* is `policy_entry_is_live`'s question and it
  reads the verifier's real clock, by design (S-8). Past the 180 s mark the entry is dead, a
  dead entry caps nothing (C-9), `expires_at_cap` is `None`, and the lifetime falls back to
  `ttl_ms` — **`3_600_000`, which is exactly the value the defect under test produces.** So
  the row did not merely flake; it flaked *into* a false accusation.
  ⚠ **The canonical `make test` is ~197–215 s**, so this row was already past its own
  validity window on a warm image. A time-windowed fixture must outlive the suite by a wide
  margin, and **injecting a clock into one limb is not injecting a clock** — grep the
  predicate for its own `time.time()` before believing a `now_ms` parameter.

- ⭐⭐ **A SOURCE-KEYED GATE THAT ASSERTS AN *ABSENCE* GOES GREEN THE MOMENT THE CODE MOVES
  FUNCTION, AND RELOCATING CODE IS A NORMAL THING TO DO.**
  *2026-11-02, moving `tree:put`'s admission ladder into `_admit_put_entity` for F200.
  Enforcement point:
  `tests/integration/test_tree_put_error_rows_appendix_a.py::test_the_peer_has_no_authoring_arm`
  now reads **both** functions' sources, concatenated.*
  The gate did `inspect.getsource(tree_module._handle_put)` and then asserted
  `"Entity.from_dict(entity_data)" not in source` — *"a peer MUST NOT author a submitted
  entity's content_hash"*. Moving the ladder out left `_handle_put` with neither constructor
  in it, so **the negative assertion passed over a string that no longer contained the
  subject at all**, and would have kept passing forever.
  ⭐ **It was caught only because the same test had a POSITIVE assertion beside it** —
  `"Entity.from_wire_dict(entity_data)" in source` — which failed loudly. **A positive
  assertion over the same source is the guard that makes a negative one survive a
  refactor**: pair them, or the absence check becomes a check of the wrong file.
  ⚠ Same class as the scanner-`MINIMUM_SITES` guard in `test_status_code_hygiene_x10.py` and
  go's own sweep guard: *a matcher that matches nothing reports byte-identically to a clean
  tree.*

- ⭐⭐ **A FIXTURE FOR A MODE THAT RESOLVES MUST BUILD ITS *NEW* VALUES IN THAT MODE TOO, OR
  THE ROW READS RED WHILE THE CODE IS RIGHT.**
  *2026-11-02, the item-34 behavioural row. Enforcement point:
  `_identity_resolved_member()` in `tests/integration/test_companion_draft12_quorum.py`,
  used for both the starting set and the rotated-to set.*
  The row rotates an `identity-resolved` group with a signed `quorum:update` and asserts the
  new set took effect. The first draft named a **bare peer hash** as the new signer: the
  update landed, the walk picked it up, and the group resolved to **`[]`** — because an
  `identity-resolved` group resolves *whatever set is in effect*, and a peer hash with no
  controller cert resolves to nothing and voids its slot (item 29). **The update had worked
  and the row said it had not.**
  ⚠ The tell is the assertion diff: `[] == [<hash>]` is *resolution produced nothing*, where
  a genuine keeper failure leaves the **old** set in place. Two different reds, one of which
  is the fixture.

- ⭐⭐ **A FIXTURE'S DOCSTRING IS WHERE THE DEFECT GETS WRITTEN DOWN AS THE RULE. FOUR
  FIXTURES HERE BOUND UNSIGNED CERTIFICATES AND *EXPLAINED WHY THAT WAS CORRECT* — AND THE
  EXPLANATION WAS THE BUG, STATED, IN PROSE, IN A GREEN TEST.**
  *2026-11-02, building go's `ROUTING-2026-11-02-b` §3/§3a. Enforcement point:
  `tests/unit/test_liveness_is_not_validity.py` (the code-side gate), plus the mutation rows
  added beside each corrected positive — `test_sub_controller_chain_with_one_unsigned_link_is_not_recognized`,
  `test_recognize_on_attest_unsigned_agent_cert_e2e`.*
  The helper said *"Bind an unsigned identity-cert attestation. Resolver doesn't verify
  signatures (verification happens at `:create` time)."* The quorum row said *"We don't
  validate K-of-N here; `current_signer_set` walks the live head by structural lookup. K-of-N
  validation happens at accept time."* Both sentences are false and both were load-bearing:
  `:create` binds without verifying, sync and `included` ingestion never pass through the
  accept point at all, and *"presence in the tree validates nothing"* (core §3.5). The
  fixtures were not sloppy — they were **faithful to a belief**, and that is what made them
  invisible.
  ⛔ **The tell available the whole time: every one of these positives had no mutation.** A
  positive row with no adversarial twin cannot distinguish *"the predicate works"* from
  *"the predicate answers yes"*, and three of these four answered yes to everything. Each
  corrected positive now ships with the unsigned arm beside it.
  ⚠ **Expect the correction to surface as a FIXTURE failure, not a rule failure**, and expect
  it to look like a regression. Four rows went red here on their *signed* controls because
  they had never needed a real signature: a trusted quorum that was an opaque 33-byte constant
  rather than a bound `system/quorum`, certs with no `mode`, a successor signed by K−1 of the
  set that judges it. **A control failing is a report about the fixture.** Reading those four
  as "my change broke things" and reverting is the available wrong turn.

- ⭐⭐⭐ **A ROW THAT ASSERTS A VERDICT CANNOT SEE A DEFECT IN *WHICH ENTITY* WAS CHOSEN.
  ASSERT THE KEEPER, NOT THE VERDICT.**
  *2026-10-21, F170 (go's P-1, `ROUTING-2026-10-21-a` §2). Enforcement point:
  `tests/unit/test_session_proof_and_first_frame.py::test_a_signing_decoy_is_not_kept_in_either_plant_order`,
  which asserts the content hash of the identity the function **returns**.*
  §4.7's checks return `(defect, verified_identity)`. Every decoy row in this tree asserted the
  **defect** — `first_frame_defect(...) is None` — and F170 is a defect in the **identity**: a
  same-key `system/peer` with one extra data member satisfied every clause and was returned as
  the connection's `responder_identity`. The verdict is `None` either way, so **nine rows over
  two rounds could not see it**, and the cost lands one frame later at §3a, where every
  response the honest peer signs names its floor hash and the initiator discards all of them.
  **A dial that completes and then delivers nothing is not a verdict any row asserts.**
  ⭐ **arch's own wording for the row carried the distinction and we nearly read past it:** *"the
  existing decoy row asserts that the session **keeps** the entity whose hash is derived from
  the key."* **Keeps**, not *admits*. When a function returns a choice as well as a judgement,
  the choice needs its own assertion — and the way to find these is to ask **what does the
  caller do with the second return value**, which here was *"records it as the identity every
  later signature is checked against."*

- ⭐⭐⭐ **AN ADVERSARIAL FIXTURE CARRIES EVERY PROPERTY BUT THE ONE UNDER TEST — AND IT
  ASSERTS ITS OWN PRECONDITIONS, BECAUSE AN INPUT REFUSED BY AN EARLIER CLAUSE SCORES THE
  TEST GREEN FOR FREE.**
  *2026-10-21, F170. **Five independent peers and this one had the identical blind spot**, which
  is as close to a ratified shape as evidence gets. Enforcement point:
  `tests/unit/test_session_proof_and_first_frame.py::_signing_decoy`, which asserts the decoy's
  peer-id derivation, its off-floor hash and that its own signature **verifies**, before the row
  uses it.*
  `entity-core-keystone` rebuilt all five M1 peers' §4.7 decoy tests and reported the cause:
  *"every M1 decoy test planted a decoy that signed nothing, so the signature clause refused it
  before F170's question could come up"* — **all five passed under DRAFT 2 while each kept the
  wrong entity.** Ours were the same: an unrelated key (fails the derivation comparison) or an
  entity with no `public_key` (fails the shape guard). Each row was *about* the last clause and
  every input died at the first.
  **The mechanism is ordering, so it is general.** A conjunction of clauses refuses at the
  earliest failure, so a fixture that fails any earlier clause tests the earlier clause and
  reports on the later one. **The cheap enforcement is to assert the preconditions in the
  fixture**, not in prose: a decoy *for the identity rule* must be one whose signature
  verifies, and the three lines that say so are what make the row evidence about F170.

- ⭐⭐ **A STATUS PAIR IS ONLY A DISCRIMINATOR WHILE BOTH OF ITS MEMBERS ARE REACHABLE — AND A
  RULING CAN TAKE THAT AWAY WITHOUT TOUCHING THE CODE THE ROW IS ABOUT.**
  *2026-10-21, arch's C-4 against `SA-PY-98`. Enforcement point:
  `tests/integration/test_outbound_sub_dispatch_authorization_pd2.py::TestTheAmbientArm::test_ambient_authority_at_a_foreign_peer_does_not_dispatch`,
  re-armed on whether a credential fetch was attempted, plus the file header that now says the
  old discriminator is gone for one arm.*
  That whole file's discriminator was *"`403` refused before dialing, `502` went looking for a
  route"* — sound, and it was the evidence for `SA-PY-29`'s inversion. C-4 ruled that a PD-2
  denial at an **unreachable** target answers the transport fact, so the refused case and the
  **unenforced** case now wear the same status, and the row would have scored the original
  defect green. Nothing in the code under test moved.
  **What replaced it is a shape worth reaching for first: assert that the step ran, not what it
  answered.** Only a Dimension-4-only denial can cause a credential fetch, so spying on the
  fetch distinguishes *"the gate ran and this was its obstacle"* from *"no gate"* under any
  ruling about the status. **When a row's evidence is a status, write down what else would
  produce that status** — the answer is the row's blast radius, and a ruling is one of the
  things that can enlarge it.

- ⭐ **A NEGATIVE ASSERTION IS NOT A PIN: `code != "invalid_path"` IS SATISFIED BY A `500`, BY A
  `200`, AND BY EVERY CODE THAT IS NOT THAT ONE.**
  *2026-10-21, F171 / keystone's G-K33-6, reported by go: "F171 conforms by static trace; your
  only test asserts `code != invalid_path`, so nothing pins the `403`." Enforcement point:
  `tests/integration/test_member_types_and_admission_0_8_3_29.py::test_a_concrete_target_at_another_peer_is_not_an_admission_refusal`,
  now `assert pair == (403, "capability_denied")`.*
  The row was written while the question was *"does admission over-refuse?"*, and for that
  question `!= invalid_path` is the whole claim — which is why it looked complete. Once the
  rule gained a positive answer (*"`check_resource_scope` validates every concrete target, so
  it is `403 capability_denied`"*) the row stopped covering it, **and nothing about the row
  changed to say so.**
  **The test: ask what else passes this assertion.** A negative is a pin only when the
  complement is one value. Three rows in this tree were written as *"not the wrong code"* while
  the spec was still deciding the right one, and each is a row that will not notice when the
  right one stops being answered.

- ⭐⭐⭐ **A REFUSAL ARM IS ONLY AS REACHABLE AS THE TEST ABOVE IT — AND A CORRECT ARM UNDER A
  WRONG PREDICATE IS INDISTINGUISHABLE FROM A FIXED DEFECT.**
  *2026-10-20, go's P-2 second half (`ROUTING-2026-10-19-e` §1), the **second consecutive
  round** on the same function. Enforcement point:
  `entity_handlers/relay.py::_handle_forward`'s two refusal arms, placed **above**
  `next_reachable` with the history written between them, plus go's
  `relay.relay_hop_refused_by_the_next_relay_is_403_not_fallback`.*
  Last round we closed *"our own gate's refusal is shaped exactly like a dead socket"* by
  **adding a refusal arm**. The arm was right. We placed it **below**
  `next_reachable = result.ok or result.result is not None` — a predicate answering *"did the
  next hop answer?"* — and **a refusal the next hop ANSWERS carries a body**, so the predicate
  is `True` of it. The one input `EXTENSION-RELAY` 1.8 §3.1.1 names as *the* refusal was the
  one input that could not reach the arm written for refusals. The peer answered `200
  forwarded` to a hop that had just refused it.
  **Why no reading finds this.** Every line of the arm is correct; the citation is correct; the
  code it returns is correct. The defect is *where it sits*, which is invisible unless you ask
  what the branch above is true of. We had just written that function, with the rule in hand.
  **The generalizable check, and it is cheap:** when you add a branch for a case a rule names,
  **construct the rule's own example and assert it reaches YOUR branch** — not merely that the
  answer is right, because a wrong branch above can produce a right answer for every input you
  happened to try. Concretely: for each guard above your new arm, ask *"is this guard true of
  the input my arm is for?"* One question per guard.
  ⚠ **And the direction of the trap: adding an arm feels like closing the case.** A diff that
  *adds* handling reads as more coverage, and it is the one shape where the thing you added can
  be dead on arrival while the suite goes green — because the rows you wrote for it drive the
  input through the path you were thinking about, which is the path above it. Found by a wire
  probe at another seat, as the first one was.

- ⭐⭐ **A ROW THAT PASSES WITH THE MECHANISM DELETED IS MEASURING SOMETHING ELSE — SO MUTATE
  THE MECHANISM, NOT A NEIGHBOUR.**
  *2026-10-20, the F67 ceiling row in `tests/integration/test_pd2_connects_then_gates.py`.
  Enforcement point: that file's third row, rewritten to assert the structural property and
  mutation-verified against the predicate that actually carries it.*
  Written first in the obvious behavioural shape — the target grants `put`, the handler's grant
  has only `get`, assert the `put` stays refused. It passed. **It also passed with the ceiling
  mutated into F67 itself** (`outbound_denied = None` the moment a credential is obtained),
  while the refused-twin row beside it reddened. So it had never measured the ceiling.
  **The reason is the finding, and it was better than the row:** a credential is fetched only
  when Dimension 4 is the entire obstacle, which means dimensions 1-3 have *already* passed on
  the handler's own grant. A dispatch whose operation the grant does not cover never reaches
  the credential path — so the confused deputy is not refused there, it is **unconstructible**,
  and no behavioural row can tell those apart. The row now asserts *no credential is fetched*,
  and reddens only when the worth-dialing predicate is widened.
  ⚠ **The mutation that told us was not the first one we tried.** Disabling one arm of the
  predicate left the row green because the *other* arm also refused that input — so the first
  mutation under-reported and read as *"the row is fine."* **A mutation that leaves a row green
  has not shown the row is sound; it has shown that one mutation does not reach it.** When a
  predicate is a conjunction, mutate it to the constant, not one conjunct.

- ⭐⭐ **TWENTY ROWS THAT ALL STUB THE SAME SEAM ARE ONE ROW — AND IT IS A ROW ABOUT THE STUB.**
  *2026-10-19, PASS 7's five route/relay reds. Enforcement point:
  `tests/integration/test_route.py`'s last five rows (the real gate, the real producer, the real
  refusal) plus
  `tests/unit/test_a_sub_dispatching_builtin_declares_its_authority.py`.*
  `tests/integration/test_route.py` had **twenty** rows for RELAY §3.1.1's intermediate hop and
  its file header says why: *"capturing the outbound forward via a recording dispatcher."* Every
  one of them therefore asserted what the handler *passed to* `ctx.execute` — the popped route,
  the rewritten `next_hop`, the opaque inner — and **not one could observe what `ctx.execute`
  did**, which was refuse the dispatch `403` before the dial, because `system/relay` declared an
  empty own grant. Five cohort rows saw it the first time a second peer existed.
  ⛔ **The count is what makes this worth an entry.** One stubbed row is a known trade; twenty
  reads as thorough coverage of the hop, and the depth of the file is what stopped anyone asking
  whether the seam under all of them was ever driven. **Coverage of a seam's INPUTS is not
  coverage of the seam.**
  ⚠ **And a stub is not fixed by making it faithful once.** The repair here is two-sided: rows
  that drive the real collaborator for the properties that live in it, and a **producer pin** for
  the stub's own shape (below), so the remaining stubbed rows cannot drift.
  ⭐ **The cheap general move is to ask, per stubbed seam, *what does the real one do that this
  cannot?*** Here the answer was *"refuse"* — a whole outcome class the fake had no
  representation for.

- ⭐⭐ **A STUB ONE FIELD SHORT OF ITS PRODUCER DEFINES AWAY THE DISCRIMINATOR, AND THE CODE THEN
  CANNOT TELL THE TWO CAUSES APART EITHER.**
  *2026-10-19, srcr5. Enforcement point:
  `tests/integration/test_route.py::test_remote_execute_transport_failure_carries_bad_gateway`
  — the stub is now pinned against `Peer._remote_execute`.*
  srcr5's fixture built a transport failure as
  `ExecuteResult(status=502, error="Remote execute failed: no route to peer")`. The real producer
  sets a third field on all three of its transport-failure returns: `code="bad_gateway"`. That
  field is **the entire discriminator** between *"the next hop is unreachable"* and *"our own
  PD-2 gate refused this dispatch"* — both are `not ok`, both are bodyless, and only one carries
  a code.
  ⛔ **So the handler was written against the stub's world, where the two are indistinguishable,
  and it treated them as one thing**: a refusal took §6.2.1's fallback and this peer answered
  `200 queued-fallback` for a hop it was never authorized to make. **A fixture missing a field
  does not merely fail to test that field — it teaches the code that the field does not exist.**
  ⭐ **The rule: a hand-built stand-in for a real return value is asserted against the real
  producer, in a row of its own.** It is two lines, it names the producer, and it is what stops
  *"the shape I remembered"* from becoming the shape the code is designed for.

- ⭐ **SECOND SHAPE OF *"A GREEN ROW WHOSE GREEN COMES FROM SOMEWHERE ELSE"* — AND THIS TIME IT
  CAME FROM THE DEFECT ITSELF.** ***RATIFIED 2026-10-19.***
  *Enforcement point: the same srcr5 row, now reaching the fallback on the transport code rather
  than on any failure.*
  The first instance (2026-10-14) was a row that passed *because another rule* happened to catch
  it. This one is worse: `relay_source_route.srcr5` — *"unreachable intermediate → §6.2.1
  fallback"* — **passed only because of the bug.** Its stranger next hop produced a PD-2
  `403`, the handler misread the refusal as unreachability, and the fallback fired. Remove the
  defect without care and the row goes red for the right reason, which is exactly what happened
  mid-fix.
  ⚠ **So a row that must keep passing across a fix is a constraint on the fix, not a
  reassurance.** The question to ask of every still-green row beside a defect is *does its green
  depend on what I am about to delete?* Here it did, and the answer was to make unreachability
  establishable on its own evidence (the transport's code) instead of by elimination.

- ⭐⭐ **A ROW THAT DRIVES ONE GRANT CANNOT SEE *WHERE IN THE CHAIN* ITS ANSWER CAME FROM. TO
  PIN AN ORDERING, DRIVE TWO SCOPES WHOSE ANSWERS DIFFER.**
  *2026-10-19, post-`0.8.3.29` D-16. Enforcement point:
  `tests/integration/test_member_types_and_admission_0_8_3_29.py::TestControlCharactersAreRefusedAtAdmissionAheadOfScope::test_the_refusal_is_the_same_answer_at_a_scope_that_would_deny`.*
  D-16 requires a control character in a `resource` entry to be refused at **admission**, ahead
  of scope. The refusal existed here and ran in the wrong place — at storage, after scope. Under
  a grant that reaches the handler the answer looked right (`400 invalid_path`); under a grant
  that does not, scope answered first and the control character was never read.
  ⛔ **So the two inputs that distinguish the two implementations are a refusable path at a
  scope that would DENY, and its clean control at the same scope.** Before the fix both answered
  `403 capability_denied` — indistinguishable. After, the first is `400` and the second stays
  `403`. go measured exactly that pair and reported it; a row driving only the permissive grant
  scores the defect green.
  ⚠ **The cheap discriminator is a target in a foreign namespace**, not a delegated child grant:
  anything whose scope answer differs from its admission answer establishes *"one answer at every
  scope"*, and a `fixture_peer_id()` costs nothing to set up.
  ⭐ **Generalized: to test that check A precedes check B, you need an input that A refuses and
  B would refuse DIFFERENTLY.** Two checks that answer the same code are unorderable by
  observation, which is also why §3.3's distinct codes are load-bearing rather than cosmetic.

- ⭐ **PAIR EVERY REFUSED INPUT WITH AN ADMITTED ONE FROM JUST OUTSIDE THE REFUSED SET — IT IS
  NOW A REQUIREMENT ON OUR OWN CHECK SETS, NOT ONLY THE COHORT'S.**
  *2026-10-19, F165 → arch's `GUIDE-CONFORMANCE` §2.4a. Enforcement point: every row added in
  this round carries its admitted twin — the D-16 rows pair `a\x01b`/`a\x7fb` against
  `a\u0085b` and `a b`; the F160 rows pair the decoy-tolerated frame against a frame of decoys
  only.*
  §2.4a now **requires** it, and the reason is measured on both sides of the cohort: go's D-14
  test *"drove 12 refused inputs and no admitted one"*, so its over-refusal of
  `exclude: ["/*/secret"]` was invisible to the very test written to cover the rule; and our own
  `validate_path_chars` refused the whole C0 range for months while citing a §1.4 sentence that
  did not exist, with no row asserting that C1 and SPACE are **admitted**.
  ⛔ **A refusal-only suite cannot distinguish the rule from a wider rule that contains it.**
  The admitted half is what fixes the boundary, and it is the half that catches the class of
  defect where a predicate quietly drifts toward *"unusual input"*.
  ⚠ **An any-candidate fix needs the same pairing for the opposite reason:** a quantifier over
  candidates must not weaken what one candidate has to satisfy, so the refused twin is *"every
  candidate is a forgery → still refused."* Without it, `return True` passes.

- ⭐ **BEFORE CLAIMING A ROW IS LOAD-BEARING, REVERT THE FIX AND WATCH IT FAIL — AND EXPECT ONE
  OF THEM NOT TO.**
  *2026-10-19. No enforcement point; this is the practice. Cost: two scripted edits and two
  test runs.*
  Each fix this round was reverted in place and the new rows re-run. The D-16 rows went red (the
  ordering row reporting go's exact `(403, capability_denied)`), and three of the four F160 rows
  went red. **The fourth passed under the reverted code**, and finding that out is the value:
  go's narrower decoy shape — a second `system/peer` with the same key and an extra ignored data
  member — was **never live here**, because `verify_session_proof` rebuilds the identity
  from the presented `{public_key, key_type}` and never reads the candidate's carried
  `content_hash`. go's seat compared the carried hash, which is what made the extra member
  load-bearing there.
  ⚠ **The row stays, with its docstring corrected to say it passed before the fix.** It pins
  *recompute, never trust* (§5.2) and is one line from being live. ⛔ **What is not acceptable is
  the version of that docstring that implies it was red** — a row described as a regression test
  for a defect the seat never had is a false claim about the build, and the only way to know
  which you have is to revert.


- ⭐⭐⭐ **A DROPPED FIELD DOES NOT ONLY LOSE A DIAGNOSTIC — IT TAKES UNRELATED CHECKS DOWN WITH
  IT, AND THEY FAIL AS *"the control failed, so the row is not driven."***
  *2026-10-18, closing `SA-PY-34` because go's F128 row could not run. Enforcement point: the
  internal-dispatch choke point in `peer.py` now fills `ExecuteResult.code` from the refusal
  entity, so the field cannot be dropped per call site.*

  The `*` storage handler forwarded an upstream refusal as `{"error": result.error}` — and
  `result.error` was `None`, because the code **and the message** live inside the refusal
  entity (`{type: system/protocol/error, data: {code, message}}`) while the conversion read a
  top-level `error` key almost no handler writes. So it answered `{"error": None}`: **no code,
  no message, nothing.** Filed as `SA-PY-34` and deliberately left, on a sound argument
  (*"minting one here would fabricate a claim about a refusal this handler did not make"*).

  ⛔ **What the gate reported was not a missing code. It was an ORDERING row that could not be
  measured**: `session_amend_f128_resource_admission_first` asserts that resource admission
  precedes handler resolution, using a `404 handler_not_found` as one of its two **controls** —
  and read *"answered 404/<no-code-field; raw=map[error:<nil>]>"*, so the control failed and the
  assertion never ran. **A field we chose not to carry made a check about something else
  unrunnable, and the failure named the control rather than the cause.**

  ⚠ **The transferable rule: when a row fails on its CONTROL, the defect is upstream of what
  the row is about.** Read the control's own diagnosis first — three of this round's seven reds
  were the row's subject and the fourth was its scaffolding, and they need completely different
  fixes.

  ⭐ **And the filing's premise had expired without the filing noticing.** `SA-PY-34` said
  *"`ExecuteResult` … **drops** `result.data.code`, so an in-process sub-dispatch cannot forward
  the code"*, and the fix was *"13 construction sites and a separate change."* By 2026-10-18
  `ExecuteResult` **had** a `code` field (added for arch's `2026-10-01-d` §4.3, *"given a code as
  the rows that need it arrive"*) — so forwarding was reporting, not minting, and the whole
  objection was moot. **A deferred filing records a premise, and nobody re-reads the premise
  when the surface it names changes.** Worth asking of any open `SA-PY-n` whose remedy begins
  *"the fix is to plumb X through Y"*: has Y grown X already?

- ⭐⭐⭐ **AN ARM WITH N CAUSES NEEDS A ROW PER CAUSE: ONE OF N IS WIRE-INDISTINGUISHABLE FROM
  N OF N, AND THE CAUSE YOU PICK IS THE ONE THAT WORKS.**
  *2026-10-16, §4.11 arm (f), found by go's pipelined DRAFT 6 row. Enforcement points: the
  behavioural half is `tests/integration/test_preadmission_refusal_4_11.py`'s arm-(f) row,
  now **parametrized over all five causes**; the structural half is
  `tests/unit/test_every_refusal_declares_its_stream_disposition.py`, which reads the class
  hierarchy so a sixth cause fails before anyone invents a frame that drives it.*
  §9's arm (f) binds *"the members whose frame was consumed whole — (a1), (b), (c), (d),
  (e)"*: a pre-admission refusal must not cost an admitted in-flight request its response.
  Our row drove **(a1)**, the undecodable frame — and (a1) is the single cause that raises a
  `FramingError`, the only class carrying 0.8.2.25's `(status, code, stream_synchronized)`
  triple. `HashValidationError` is not a `FramingError` and never got the triple, so the serve
  loop's `getattr(e, "stream_synchronized", False)` read **False** and the peer **closed the
  connection** after emitting arm (d)'s coded frame.
  ⚠ **The `getattr` default is the shape, not the typo.** It is a correct fail-safe for an
  *unforeseen* exception and a silent wrong answer for a *foreseen* one, and nothing told them
  apart. `DR-5`'s *"N−1 of N is wire-indistinguishable from N of N"* is written about
  ingresses and transfers verbatim to the causes of one arm.
  ⭐ **And it is only visible through arm (f).** Arms (a)–(e) all pass on a peer that emits the
  frame and then closes, which is *why* §9 scores (f) separately — a sentence this class's own
  docstring already carried, describing a state it believed fixed. The suite was **5,540
  green**; the instrument was a counterpart's row that pipelines a frame behind the refusal.

- ⭐⭐ **A VECTOR FIXTURE THAT RECOMPUTES CAN AUDIT THE VECTOR'S PROSE; ONE THAT PASTES THE
  PUBLISHED VALUES CANNOT.**
  *2026-10-16, go's DRAFT 6 name vector. Enforcement point:
  `tests/unit/test_request_name_draft6.py` builds the three entities from their declared
  `data` **hex** and hashes them locally; go's intermediate hashes are never inputs.*
  go published the vector as three `(type, data)` pairs, a 106-byte preimage and a 33-byte
  name — and listed the two `included` hashes **against the wrong types**. `entity-core-rust`
  caught it and this implementation confirmed it in one run, because our fixture derives what go
  published rather than copying it. A fixture built from the published hashes would have
  agreed with the swapped prose and been **structurally unable** to see it.
  ⚠ **The vector itself was right** — the array is sorted by key, so the swap cancels — which
  is what makes this the dangerous shape: a wrong label in a document that produces a correct
  answer, waiting for the one seat that indexes by label. This is the §7.4 fixture class
  (*"four fixtures spelled the prefix fixed-width and agreed with the defective decoder"*) in
  its documentation form.
  **The habit: when you reproduce someone's known-answer vector, reproduce its INPUTS.** A row
  that pastes the published intermediates checks your arithmetic against their arithmetic and
  nothing against their prose.

- ⭐⭐ **A PROBE FIXTURE THAT WRITES AN ILLEGAL FRAME IS ASSERTING A VERDICT ABOUT ITSELF.**
  *2026-10-16, carried-request DRAFT 7. Enforcement point: `tests/wire_frames.py` — the legal
  shapes live in one module, and each illegal one is named for what makes it illegal and built
  by breaking a legal one.*
  **Every** probe in this suite that drove the decode boundary built its frame as a dict
  literal, and **all of them wrote two things a conformant sender never writes**:
  `included: {}` and a root with no `content_hash`. Under DRAFT 7 both are refused for their
  own sake, so each of those rows would have been scoring the fixture. The arm-(f) rows were
  the worst case — they proved a connection survives a refusal by driving **two more
  refusals**.
  ⚠ **This file's own docstring already recorded the same shape one member earlier**: an
  earlier draft spelled `Execute.TYPE` as the literal `"system/execute"`, so every *"valid"*
  frame took the wrong-root-type branch. Same file, same fixtures, second member of the frame.
  **A fixture is a claim about what production sends, and it needs a derivation rather than a
  literal.** `entity-core-go` fixed the identical `included: {}` literal in their own probe the
  same week, which makes it two of three seats.

- ⭐⭐⭐ **A GREEN ROW WHOSE GREEN COMES FROM A DIFFERENT RULE IS NOT EVIDENCE — AND THE ONLY
  REASON WE SAW IT WAS THAT IT HAD SEVEN SIBLINGS.**
  *2026-10-14, go's `session_refused_authenticate_ends_session`. Enforcement point: none
  possible as a check — this is a reading rule for a mixed result, and the habit it asks for is
  **explain the green ones too, when their siblings are red**.*
  §4.2 says *"a refused `authenticate` is answered, then the responder drains and closes."* We
  had built the answer and the drain, never the close. go's seven `session_authenticate_*` rows
  all failed with *"answered 401/… but then: the session stayed open past 5 s"* — and the one
  row named for **exactly that rule** passed. It passed because it pipelines a `connect:renew`
  behind the refusal, and a pre-establishment `renew` hits a different close path in our peer.
  ⚠ **Had that row existed alone, it would have certified the rule as built**, in a check set
  written by another implementation, against a peer that did not implement it. The siblings
  were the instrument; the named row was the decoy.
  ⭐ **What this changes in how we read a validator log:** when a family is mostly red, the
  green member is the first thing to explain, not the last. *"This one works"* in a failing
  family is a claim about a second mechanism, and nobody wrote it down.

- ⭐⭐ **A ROW THAT ASSERTS A UNIVERSAL IS SATISFIED BY EVERY WRONG STATE THE SUBJECT CAN BE
  IN.**
  *2026-10-14. Enforcement point: `tests/unit/test_types.py::test_connect_authenticate_fields`
  now asserts the **whole field dict** against §3.8, field for field.*
  The row read: *"all fields should NOT have `optional=True`"* — and it looped over whatever
  fields happened to be there. The type it guarded declared a **retired** field (`nonce`), was
  **missing two required ones** (`protocols`, `timestamp`), and omitted three optional ones.
  **The assertion was true in every one of those states**, and it is the only row that names
  this type. A cross-impl census found it in one line.
  **The habit: for a declaration, assert the declaration** — the whole dict, equality, against
  the spec's own text. A quantifier over the fields you happen to have cannot see a field you
  do not have.

- ⭐⭐ **`except Exception` IN A PROBE HELPER REPORTS THE HELPER'S OWN BUG AS THE DEFECT THE
  ROW WAS WRITTEN TO CATCH.**
  *2026-10-14, writing the §4.10 (e)/(f) liveness probe. Enforcement point: the helper now
  catches only `(TimeoutError, ConnectionError, IncompleteReadError)`, and the row says why.*
  `_is_alive(session)` sent a frame, waited for an answer, and returned `False` on **any**
  exception. A `NameError` in the helper (an import I had not added) made both rows fail with
  *"an established session was closed by §4.10 (f)'s deadline"* — **the exact message they
  print for the defect they exist to catch**, in a tree where no such defect existed.
  ⚠ **A liveness probe's exception set is part of its assertion.** The transport's
  end-of-direction errors mean *closed*; everything else means *this probe is broken*, and
  collapsing the two makes a broken probe indistinguishable from a true finding — in the
  direction that costs you a real investigation.


- ⭐⭐⭐ **A FIXTURE THAT HANDS A HANDLER A BETTER-FORMED VALUE THAN THE WIRE DOES IS NOT A
  TEST OF THE WIRE PATH — AND IT PASSES.**
  *2026-10-12, core rev 14 S-15 rule 3 (K-38). Enforcement point:
  `tests/unit/test_s15_mints_are_bounded_by_the_caller.py::test_register_persists_the_callers_
  chain_so_parent_resolves_later` builds its caller capability as `token.data`, the bare dict
  the dispatcher actually passes, and is mutation-checked against the entity-shaped form.*
  S-15 rule 3 records the caller's token as a handler grant's `parent`; dispatch resolves it
  from durable state. We built the mint, built the reader, wrote the row, went green — and the
  cohort gate failed **both** K-38 rows on their *positive controls*: the handler was refused
  **before** anything was revoked. Three sub-defects, and the last one is this entry.
  Our dispatcher sets `caller_capability = verification.capability_entity.data` — the **bare
  data dict**, no `type`, no `data` key. The row's fixture built it with
  `to_dict(include_hash=True)` instead, so the walk found a `data.parent`, re-hashed a
  well-formed entity, and did the right thing with a value no wire request produces. Against
  the real shape the walk collapsed to one link and `Entity.from_dict` built a **typeless**
  entity whose hash is not the one recorded as `parent`.
  **Ask of every fixture: did I construct this, or did I copy what the dispatcher constructs?**
  For anything that walks, re-hashes or re-encodes a caller-supplied value, grep the
  dispatcher for the field's assignment and use *that* expression. This is rust's *"assert on
  the artifact, not the verdict"* one level further out: assert on the artifact **in the shape
  the wire delivers it**.

- ⭐⭐ **A POSITIVE CONTROL IS THE ONLY THING THAT CATCHES A RULE THAT REFUSES EVERYTHING —
  AND A ROW WHOSE FIXTURE ESTABLISHES THE STATE THE BEHAVIOUR IS SUPPOSED TO ESTABLISH CANNOT
  CATCH IT EITHER.**
  *2026-10-12, same round. Enforcement point: the row above presents a token it asserts is
  **not** in the store first (`assert store.get(...) is None, "fixture must not pre-store it"`).*
  Every local K-37/K-38 row built its caller token with `store.put(...)` to make the fixture
  work. That is the one thing a wire caller never does — the token arrives in `included`,
  request-scoped, and persists nothing. So the rows proved the mint and the reader and were
  **structurally incapable** of proving that `register` establishes the durable state the
  reader depends on. go's rows caught it because they drive the sequence over a socket and
  assert the **200 before the revoke**.
  Two habits: when a rule's effect is *"refuse X after Y"*, the row asserts **not-refused
  before Y** as loudly as refused after. And when a fixture calls `put`/`set`/`emit` to set
  something up, ask whether the thing under test is supposed to be what puts it there.

- ⭐⭐⭐ **WHEN A ROW DRIVES A SEQUENCE, THE ORDER *IS* THE FIXTURE — AND AN ATTACK THAT
  REORDERS THE SAME THREE STEPS WILL PASS IT.**
  *2026-10-09/10, core rev 9 S-7 → rev 10 A-32 (our `SA-PY-82`). Enforcement point: the
  replacement row drives the refusal rather than the ordering
  (`tests/integration/test_s7_durable_write_bound.py::test_an_unresolvable_revoke_records_
  nothing_then_the_chain_binds`), because the mechanism the ordering protected is gone.*
  We found a floodable cache, fixed it by promoting an entry when the chain it names resolves,
  and wrote an end-to-end row: **revoke → use → flood → still revoked.** Green, mutation-
  checked, and **half a fix**. The attack is **revoke → flood → use**: the flood lands before
  the first use, so nothing has been promoted yet and the record is gone. Arch found it by
  reading the remedy; our row could not, because it had the steps in the order the fix was
  written for.
  **A row over a sequence proves the sequence it drives and nothing adjacent.** If a fix's
  safety depends on *when* something happens, enumerate the orderings of the steps and drive
  the ones the fix does **not** obviously survive — and say in the docstring which orderings
  are driven, so the next reader can see the gap instead of inferring coverage.

- ⭐⭐ **PIN A PREDICATE WHERE IT IS DECIDABLE, NOT WHERE IT IS DRAMATIC — AND IF THE WIRE ROW
  SURVIVES THE MUTATION, SAY SO IN THE ROW.**
  *2026-10-10, core rev 10 S-10 (A-41), `SA-PY-88`. Enforcement points: the unit row
  (`test_pr8_granter_aware_canonicalization.py`) goes red on the mutation; the wire row
  (`test_rev9_carried_deliver_token.py::test_a_presented_capability_without_its_granter_is_
  refused`) carries its own limitation in its docstring.*
  A-41 says *"a granter that does not derive refuses the request"*, and its reasoning names a
  wire scenario: a foreign granter that could not be found was framed at the local peer. We
  wrote the wire row for exactly that scenario and then mutation-checked it: **it stays
  green**. Verifying a presented chain checks each link's signature against its granter's
  public key — the very entity withheld — so the chain walk refuses one layer **above** the
  frame, and the fail-open is unreachable there. It was reachable on the **store-only**
  in-process paths.
  Two habits out of it. **(1)** A clause's own illustrative scenario is not evidence that the
  scenario is drivable at the layer it mentions; check what refuses first. **(2)** When a row
  cannot discriminate but is still worth keeping for its outcome, **write the limitation into
  the docstring and name the row that does discriminate.** A row whose docstring claims the
  mechanism, while the mutation leaves it green, is worse than no row: the next reader counts
  it as coverage.

- ⭐⭐ **A CONTEXT SHIM IS WHERE A WIDENED READ FAILS SILENTLY, AND A CATCH-ALL TURNS THE
  ATTRIBUTE ERROR INTO A WRONG VERDICT.**
  *2026-10-08, core post-0.8.3.25 rev 7 R-1. Enforcement points:
  `entity_handlers.quorum._HookCtx` now carries `included`;
  `attestation._request_view` reads it with `getattr`; the quorum hook's `except` logs what it
  swallowed.*
  R-1 made an inbound EXECUTE's `included` request-scoped, so the attestation validators had
  to widen from *"the store"* to *"this request's view, then the store"*. The quorum
  cache-invalidation hook passes a **shim** — `_HookCtx`, carrying `emit_pathway` and nothing
  else — so the widened read raised `AttributeError` **inside the hook's bare `except
  Exception: pass`**, which exists for the legitimate case *"the signature is not there
  yet"*. The hook reported it as *"validation failed"* and the cache silently stopped
  invalidating. One unit row caught it, and its message was **"cache not invalidated"** — the
  symptom, three layers from the cause.
  **Three lessons, and the third is the one that generalizes.** A shim is a contract and has
  to carry every field its consumers read. A widened read should degrade (`getattr(ctx,
  "included", None) or {}`) rather than raise, because its callers may be shims. And **a bare
  `except: pass` cannot tell "the precondition is not met" from "this code is broken"** — the
  log line is the whole difference between a findable defect and a quiet one.
  **Where to look next time:** after widening anything a handler reads off `ctx`, grep for
  classes that construct a context by hand. Here that was one; it will not always be.

- ⭐ **A TEST THAT SPIES ON AN IMPLEMENTATION SEAM FAILS WITH THE WRONG STORY WHEN THE SEAM
  MOVES.**
  *2026-10-08. Enforcement point: `tests/integration/test_continuation_cross_peer.py` now
  wraps `ingest_inbound_execute`, the EXECUTE path's own seam.*
  Two cross-peer rows captured the inbound envelope by wrapping
  `Peer._store_included_entities`, which ran on every frame. R-1 stopped calling it for an
  inbound EXECUTE, and both rows failed with **"no EXECUTE envelope captured at B"** — which
  reads as *the wire dropped the frame*, not as *the instrument is pointing at a method this
  path no longer takes*. The rows are about bounds surviving the wire and had nothing to do
  with ingestion.
  **The general shape:** a spy is a dependency on an internal name, and its failure message
  describes the **subject** rather than the instrument. When a refactor moves a seam, expect
  one or two tests to fail with a story about the thing they were watching.

- ⭐ **A PROSE SENTENCE IN A PROPOSAL IS NOT A LICENCE TO BREAK A LANDED VECTOR, AND THE TELL
  IS THAT THE "FIX" TURNS A ROW RED.**
  *2026-10-08, `SA-PY-81`. Enforcement point:
  `tests/integration/test_authz_error_codes_v7_71.py::test_unresolvable_grantee_is_401_not_403`
  — which is what stopped it.*
  go reported a WARN: a constituent revoking below a group root is refused `401
  unresolvable_grantee` where S-7's prose names `403 capability_denied`. The obvious repair —
  resolve the grantee only when it claims to be the author — made the WARN green and made
  **AUTHZ-GRANTEE-1** red, a landed PR-3 vector this repo holds a row for. We reverted, kept
  the landed order, and filed the collision.
  **The judgement, stated:** a revision's prose and a landed vector are not the same kind of
  claim. Where they collide, the landed one wins locally and the collision is routed — because
  a seat that reorders on prose ends up non-conformant on the vector nobody thought to re-run,
  and *that* failure is invisible until a cohort run finds it.
  ⭐ **And the row did its job.** It existed, it was specific about the ordering, and it fired
  within one test run. That is what a vector row is *for*, and it is worth noticing when one
  pays for itself.

- ⭐⭐ **A UNIT TEST OF A PREDICATE CANNOT SEE A SECOND PREDICATE DOWNSTREAM OF IT, AND THAT IS
  THE SHAPE OF THE QUESTION RATHER THAN A GAP IN THE TESTS.**
  *2026-10-07, step 1 under post-`0.8.3.25` rev 5. Enforcement point:
  `tests/unit/test_the_validator_found_what_units_could_not.py` — seven rows, one per gap,
  named for the honest order.*
  Five defects shipped past a full local suite and were found by one cross-impl run. **Every
  one was a correct predicate with a passing unit test beside it**, and every one was a hole
  between that predicate and the path that reaches it:
  (1) case (b) authorized at `verify_request` and then refused by `check_handler_scope`
  downstream — and the resource dimension needed the same bypass, so a bypass reaching one
  dimension **reads as working**;
  (2) S-13's caveat whitelist placed inside `check_caveats`, which the walk calls as
  `(parent, child)` — so a **one-link chain has no pair at all** and the leaf, the link a
  caller presents, was never read. The unit test passed because it called the function
  directly with a pair it constructed: the one shape the walk never produces for a leaf;
  (3) `register_handlers` dropping `constraint_keys`, so every built-in handler declared none
  and every grant entry carrying one was skipped;
  (4) a field added to the verifier and not to the published type — the peer behaved
  correctly and **described itself** wrongly, which no behavioural test can see;
  (5) a refusal raised as a Python exception nothing mapped, delivered as `500
  internal_error` — a correct security property reported as a fault.
  **Three of the five are a value that stops at a boundary.** The rule that follows: when a
  check is added, ask *what is downstream of it* and *what carries its verdict there* — and
  when a field is added, ask *who else writes an entity of that type*. A census beats a spot
  check, which is why (3) and (4) are now gated by comparing two lists rather than by
  checking one site.

- ⭐⭐ **A SOURCE-GREP GATE WHOSE SUBJECT APPEARS IN ITS OWN EXPLANATORY COMMENT MATCHES
  ITSELF. WHERE THE FUNCTION CAN BE CALLED, CALL IT.**
  *2026-10-07. Four instances in one session, which is what promotes it.*
  Three gates written this session failed on their first run by counting **mentions** rather
  than **emissions**, and in each case the mention was in the comment explaining the very fix
  the gate existed to hold: a `key_revoked=` count that the call site's own comment inflated
  from 1 to 3; a `"system/protocol/status"` absence-check matched by the paragraph saying why
  that type is wrong; a `declared_constraint_keys=` count (which was *correct* and found a
  real fourth call site — the same technique, used on a different question).
  This repo already knew the half about discriminators: *"a gate must be able to tell a
  sanctioned call from a smuggled one"* (the tier gates' `.execute(` / `uri=` split). The
  sharper rule is **the one above it**: a source grep is the tool of last resort, for
  properties that are **absences** (*"no caller does X"*, *"this field is never read"*).
  Where the behaviour can be produced — call the function and assert the returned value. The
  withdrawal-result row was rewritten that way and became both shorter and stronger: it now
  asserts `expires_at` is copied, which the grep could not have.
  **And the discriminator, when a grep is genuinely required, is a syntactic suffix** —
  `key_revoked=self.`, not `key_revoked` — because prose never contains the argument form.

- ⭐ **AN ARMED POSTURE IS PART OF A MEASUREMENT, AND A BARE PEER REPORTS A DIFFERENT CLAIM
  RATHER THAN A SMALLER ONE.**
  *2026-10-07, first local `validate-peer` run of this round.*
  The first measurement of this round's work against go's validator read **37 P / 11 F** on
  `security`, with a block of failures all reporting *"a VALID chain was DENIED — the chain
  checks do not discriminate"*. Every one was the **positive control** failing, which masked
  the rows the round had actually fixed. Cause: the peer was started bare, so its connection
  capability did not cover the probe's `resources: ["/*/*"]`, and refusing a child wider than
  its parent is **correct behaviour**. Armed with `--debug` the same code read **55 P / 0 F**.
  Two rules. **Start the target the way `validate-complete.sh` starts it** (`--debug`, and a
  **persistent** identity — an ephemeral one silently SKIPs the nine `multisig` rows that need
  the peer's on-disk key, and a skip counts as a failure). And **when a positive control
  fails, stop and fix that first**: every negative row behind it is unmeasurable, and the
  temptation is to read the negatives as information.

- ⭐ **MEASURE A BEFORE/AFTER IN A WORKTREE AT THE PRE-CHANGE TIP, NOT AGAINST A REMEMBERED
  NUMBER.**
  *2026-10-07. `git worktree add /tmp/py-baseline <tip>`, both peers armed identically.*
  The round's claim is *"20 rows closed, 0 new"*, and the only way to say that honestly is two
  peers from two commits in one posture against one validator binary. It also caught the one
  thing a remembered baseline would have hidden: **four `query` rows this round broke**
  (`constraint_keys` dropped by the manifest decomposition). Against a remembered *"query was
  fine"* those four would have read as pre-existing.
  ⚠ Build the validator **read-only** (`GOFLAGS=-mod=readonly go build -o /tmp/...`) and
  `git status` the sibling tree before and after — the boundary rule forbids mutating it, and
  `go run` can write `go.sum`.

- ⭐⭐ **A FIXTURE WRITTEN FROM THE IMPLEMENTATION AGREES WITH THE IMPLEMENTATION'S DEFECT, AND
  A FIXTURE HELPER'S MEASURED CONSTANT IS A TEST NOBODY READS AS ONE.**
  *2026-10-05, post-`0.8.3.24`, found while fixing §7.4's peer-id varint. Enforcement point:
  `tests/unit/test_peer_id_varint_7_4.py`, which assembles its inputs from the spec text and
  pins the encoder against the conformance emitter over all 256 codes.*
  Four fixtures here spelled §7.4's peer-id prefix as `bytes([key_type, hash_type])` — the same
  fixed-width framing the decoder used — so each asserted the defect and passed. One of them was
  **`AGILITY-DECODE-1`, a conformance vector**, whose whole job is to be independent of the
  implementation.
  ⭐ **The second witness was a number in a fixture helper.** `tests/peer_ids.py`'s
  `longer_than_46_peer_id()` asserted *"a canonical `0xFE` peer-id is 47 characters"*, with a
  paragraph explaining why. It is 48. **A helper carrying a measured constant about the system
  under test is a test of that system, and it is in the one file nobody re-derives** — it reads
  as scaffolding, so its assertion is read as a sanity check rather than as a claim.
  **Two rules.** Build a wire fixture by transcribing the spec's own assembly expression, never
  by calling the mint path you are testing or by copying the shape beside it. And when a defect
  is found, **grep the fixture library for constants about the thing that changed** — the suite
  will tell you which ones were wrong, but only if you look for them as claims.

- ⭐⭐ **A CHECK THAT FLIPS RUN TO RUN WILL BE READ AS A CODE CHANGE, AND THE COHORT RECORD KEEPS
  THE SECOND DRAW.**
  *2026-10-05, `SA-PY-71`. Enforcement point:
  `tests/integration/test_miskeyed_resolved_included_census_1_8.py`.*
  go's `preadmission_miskeyed_included_refused` reported `FAIL (status=200)` against this implementation on
  10-03 and, on 10-05, *"now a PASS. **Whatever you landed closed it.**"* **Nothing was landed
  for it.** Driving the category alone five times against an **unchanged** peer: **2 FAIL, 3
  PASS.** Two draws of one die, entered as a before and an after — and the second closed a row
  nobody re-examined.
  ⭐ **The remedy that generalizes: when a counterpart reports a row FIXED and you did not fix
  it, re-run the row N times before accepting the credit.** A congratulatory result is exactly
  the one nobody audits. Same for the inverse — we have twice accepted a red that was a timing
  artifact.
  ⭐ **And root-cause by CENSUS, not by theory.** The first hypothesis here (a content-store
  fallback admitting some entries) was plausible, explained the symptom, and was **wrong**;
  driving the forgery against *every* entry in turn refuted it in one run and produced the real
  mechanism. A census is cheap, it is the permanent check, and it leaves a table the next
  session reads instead of a coin.

- ⛔ **"RESOLVEDNESS" IS A PROPERTY OF THE RECEIVER'S GRAPH, SO A PROBER CANNOT SELECT FOR IT.**
  *2026-10-05, `SA-PY-71`.*
  go's check targets *"a RESOLVED included entry … NOT an unreferenced one"* and selects it as
  `min(hash bytes)` over the **prober's own** `included` map — which its client fills with
  *everything* from the authenticate response, a superset of what a mechanism-(b) peer consults.
  So the pick sometimes lands on an entry the target never resolves, which is the
  **unreferenced** case §1.8 item 1 / §5.2a already exempt. **The property asserted belongs to
  the target; the set selected from belongs to the prober, and they coincide only
  peer-to-peer.**
  This is *"a probe family's blind spot is the seat the prober sits in"* in a new shape: the
  blind spot is the prober's **own** envelope, which it controls and does not inspect. ⚠ **When
  writing a probe, ask which side owns each fact in its selection criterion.**

- ⛔ **A FIXTURE ONLY ONE OF TWO SIBLING GATES CAN SEE IS ONE THE MIGRATION CANNOT FIND.**
  *2026-10-05, `0.8.3.24`.*
  `.21`'s placeholder-peer-id migration fixed 26 tests and left two —
  `test_id_scope_in_the_delegation_path.py`'s `LOCAL` and `OTHER`. Not carelessness: the only
  gate reading `peers` for readability then was `grant_allows_peer`, on the **dispatch** path,
  and that file drives `grant_subset` on the **delegation** path. They broke the moment `.24`
  made `grant_readable` a precondition of both. ⚠ **So a fixture sweep is scoped by the set of
  gates that exist when you run it** — when a predicate reaches a second site, re-run the sweep
  rather than assuming the first one was complete.
  Same shape, different surface, the same day: `test_pre_establishment_execute_ce1.py`'s three
  *foreign-namespace* rows addressed `entity://someone-elses-peer-id/…`, which **is not a
  peer-id** — too short for §5.4's 46-character floor, and hyphens are outside Base58. They
  reached the foreign arm only because the path arm did not exist yet. ⭐ **Two answers for
  three inputs reads identically to two answers for two inputs**, so the discriminator row
  passed while an arm was missing; it is now three-wide.

- ⛔⭐ **MINTING A FIXTURE TO MAKE A TEST PASS CAN HIDE THE DEFECT THE TEST WAS ABOUT.**
  *2026-10-02. The most expensive lesson of the `.23` build.*
  `test_dispatch_foreign_namespace_pd1.py::test_a_foreign_handler_uri_is_refused_400_invalid_request`
  broke under `0.8.3.21` with *"code was `invalid_path`; §3.3 pins `invalid_request`"*. It was
  one of 26 fixture breaks, every other one of which really was a fixture, so it got the same
  mechanical repair: mint the `FOREIGN` placeholder into a canonical peer-id. **The test went
  green and the defect was still there** — a *canonical* foreign peer-id does not trip the new
  path arm, so minting the fixture moved the test off the failing input instead of fixing the
  code. The cohort gate caught it: `authz.dispatch_inbound_foreign_namespace_refused` still
  answered `(400, invalid_path)` where it wants `(400, invalid_request)`, because the oracle
  uses a **synthetic** foreign peer-id.
  ⚠ **The tell was in the failure message and I read past it.** *"code was `invalid_path`"* is
  not a fixture complaint — a wrong-fixture failure says *denied* or *not found*, never *the
  code is wrong*. **A test that fails on a CODE is reporting a behaviour, not a fixture**, and
  it should never be repaired by changing its input.
  **The discipline:** when a batch of tests breaks for one reason, the one whose message does
  not match the pattern is the one to read twice. A mechanical sweep is right for the batch and
  wrong for the outlier, and the sweep is exactly when an outlier stops being visible.

- **AN UNRULED PACKET AND AN ASSERTED CHECK ARE NOT THE SAME WEIGHT OF EVIDENCE.**
  *2026-10-02, the policy `peer_pattern` surface.*
  `entity-core-go` routed a reading (`.21` reaches the §6.2 policy table) to arch for
  confirmation and advised us to *"hold your own decision … or match go's fail-closed choice."*
  §1.5's enumeration omits the policy table, so holding looked right and we held.
  ⛔ **The oracle already asserted it** —
  `policy_dual_form.poldf_configure_sha256_form_peer_pattern_rejected` — and we had read only
  the packet. **Conformance is the contract; a packet is a conversation about it.**
  **The cheap check we skipped:** before holding on a surface because a ruling is pending,
  `grep` the check set for it. The question *"is anyone already measuring this?"* is one grep
  in the oracle's tree, and a check that exists outranks a packet that is still arguing.

- ⭐ **A VACUOUS GATE PASSES EVERY TEST WRITTEN ABOUT THE THING IT GATES — so the test has to
  drive the socket, not the predicate.** *2026-10-02, `EXTENSION-NETWORK` 1.15 ①.*
  The rule: the accepting end MUST NOT ping a client-style initiator until it has shown it
  serves inbound requests. The first implementation gated on py's §6.11(b) reentry binding,
  which **is registered for every accepted established connection** — so the predicate was
  **always true**, the gate never closed, and the peer went on doing exactly the forbidden
  thing. Every unit test on the predicate passed, because the predicate answered *"yes, probe
  it"* and the tests asked *"may we probe a counterpart that has shown it serves?"*
  **What caught it:** an end-to-end test that connected a real socket, stopped reading inbound
  EXECUTEs, waited ~20 keepalive intervals and then looked at **what was sitting in the
  socket**. The MUST is about the counterpart's next read, so the only faithful instrument is
  one that reads like the counterpart the MUST protects.
  **The general form, and it is not about keepalives:** a guard whose predicate can be
  trivially true needs a test that observes the guarded SIDE EFFECT, not the predicate. A
  predicate test and a vacuous predicate are indistinguishable. ⚠ And note the enforcement
  point here is a *behavioural* test, which this repo has few of — the pull toward a unit test
  on `_initiator_serves_inbound` was strong and would have shipped the defect green.
  **Enforcement point:** `tests/integration/test_keepalive_network_1_14_and_1_15.py::TestTheAcceptingEndWaitsForTheInitiator`
  — both arms, because *"never ping"* also passes the negative row alone.

- ⭐ **A FABRICATED PLACEHOLDER PEER-ID IS NOW A DENY, AND THE DENY READS AS A BUG IN THE THING
  UNDER TEST.** *2026-10-02, `0.8.3.21`.*
  §1.5 admits one `hash_type` per `key_type`, so a peer-id is no longer *"≥46 Base58
  characters"* — it is a string that decodes to a triple whose `hash_type` is canonical for its
  `key_type`. **26 tests broke here and not one of them was testing peer-ids**: they were
  testing authorization, path validation, compute and dispatch, with hand-typed placeholders
  (`"2KTestComputePeerJdaaaa…"`, `"peer123"`, `"1FZfarForeignPeer…"`) that satisfied the old
  shape floor and nothing else.
  ⚠ **The failure mode is the expensive part.** A non-canonical fixture peer-id makes
  `grant_allows_peer` fail its *target* predicate, so a test asserting *"this grant covers this
  peer"* fails with **no mention of peer-ids anywhere in the output**. `entity-core-go`'s
  advance warning (`ROUTING-2026-10-02-d` §2) is what turned an hour of misattribution into a
  mechanical sweep — the single most valuable paragraph in that packet.
  **Mint fixtures, never type them:** `tests/peer_ids.py::fixture_peer_id(label)` — canonical by
  construction, deterministic per label (so golden hashes stay stable), and **distinct per
  label**, which matters because two fixtures sharing a peer-id turn a *foreign*-namespace test
  into a local one **and it still passes**.
  ⚠ **One fixture could not be repaired in place and the reason generalizes:**
  `LONGER_PEER = PEER + "a"` was the witness for §5.4's *"46 is a minimum, not an equality"*.
  Appending a character changes the decoded pair, and **every canonical Ed25519 peer-id is
  exactly 46 characters** — so that rule can only be witnessed with a **non-Ed25519
  `key_type`** (we use the experimental-test `0xFE`, 47 chars). A seat with no non-Ed25519
  allocation cannot test §5.4's floor at all.
  **Enforcement point:** `tests/peer_ids.py` asserts its own output canonical, so a mint-path
  regression fails there rather than making every gate in the repo permissive while green.

- **A CHECK THAT ASSERTED THE OLD BEHAVIOUR IS INVERTED, NOT DELETED.** *2026-10-02.*
  `0.8.3.21` withdrew four checks here that asserted a non-canonical peer-id form was *accepted
  and canonicalized* — arch: *"checks that assert acceptance of a non-canonical form now assert
  a non-conformance and are withdrawn."* `PEER-CANON-2` ×2 and `PEER-PATTERN-1/-2` **keep their
  ids** and now test the refusal.
  **Why not delete:** deleted, the next reader has no record that this implementation ever accepted the
  form; left green, the seat is measurably wrong. The id is the thread back to the behaviour,
  and a withdrawn rule with no tombstone is re-derivable only from a changelog nobody opens.
  Same move applied to `merge_noncanonical_byte_fidelity`'s py twin under `PY-4`.

- ⭐ **INVERTING A CHECK CAN DELETE THE ONLY COVERAGE OF THE DEFECT IT EXISTED FOR — keep the
  teeth on a fixture the new rule ADMITS.** *2026-10-02, `PY-4`.*
  py's merge byte-fidelity check caught a peer that rebuilds entity `data` from decoded values,
  using a **non-canonical** fixture (`{"v": 1}` with the 1 as `0x18 0x01`). `.23` strict
  admission refuses that input, so inverting the check to expect `400 non_canonical_ecf` was
  correct **and would have left the re-encoding defect untested**.
  arch asked for both halves (`-a` §3.2): invert, **and** keep the fidelity teeth with a
  canonical fixture a lossy decoder breaks. Three were added — f16 `32768.0`, uint64 max, and
  `null` vs absent — all of which a strict-admission peer accepts and a re-encoding peer hands
  back under a different hash.
  ⚠ **`32768.0` and not `1.5`, and the difference is measured:** our encoder emits `f9 7800`
  for it and cbor2's C extension emits `fa 47000000`. The two agree at `1.5`, so a `1.5`
  fixture would not catch a regression back to the C encoder. **Put the fixture on the gap, not
  near it.**
  **Enforcement point:** `tests/integration/test_merge_byte_fidelity_and_nul_path_1_8.py::test_a_canonical_entity_keeps_its_bytes_through_a_merge`.

- **A vector whose expected value is unfilled RUNS your code and measures nothing — and it is
  green, every time, for the life of the corpus.** *Candidate, 2026-09-16.* Arch's `.26` note
  is *"nobody had ever EXECUTED a Class-B category… reading a normative artifact and running it
  are different acts, and only one of them is a measurement."* This implementation is the sharper case:
  py **executes** all three Class-B signature constructions on every suite run, via
  `emit_canonical`, and `test_emit_canonical_no_errors` asserts `errors == {}` and the result
  counts. The corpus it loads is the **pre-cross-bless STARTER** copy in which every
  `encode_equal` vector's `canonical` is `h''`. **So the act was performed and still was not a
  measurement** — an emission compared to nothing cannot disagree, and that is exactly how
  `_emit_signature` carried the losing reading undetected.
  **This is `AGENTS-STANDARD`'s *a skip counts as a failure* with an unfilled ORACLE instead of
  a skip** — and it is worse, because a skip is reported and an empty expected value is
  indistinguishable from a pass in every counter. The suite says *"64 encode_results, 0
  errors"*, which reads as coverage and is a count of *emissions*.
  **The check:** for any corpus-driven harness, assert that the expected values are **present**
  before trusting the run — and where they are absent, the oracle has to be the rule itself.
  Enforcement point: `tests/unit/test_corpus_provenance_s2.py`, which pins that the Class-B
  canonicals are still `h''` **with the retirement condition in the assertion message**, so the
  day the published corpus is adopted the row tells its reader to flip to byte equality.
  *(Its own first run corrected its author — the draft asserted py's corpus had no Class-B
  category at all; the categories are identical and 69-vs-71 is two extra `nested` vectors.)*

- **Your own DECODER is a filter between your probe and the defect — the receive-side mirror
  of "your own serializer cannot express the attack."** *Candidate, 2026-09-15.* The N4 row
  named `test_undecodable_cbor_still_gets_a_coded_frame` drives
  `b"\xff\xff\xff\xff not cbor"`. **That payload decodes.** `\xff` is the CBOR break
  marker, so `ecf_decode` returns a `BreakMarkerType` and never reaches its error path; the
  refusal came from `data.get("root")` raising a bare `AttributeError` one line later. The
  row passed, and it was measuring an `AttributeError` rather than un-parseable CBOR for the
  life of the file.
  **And the thing it was hiding is a rule of arch's own.** §4.7's widened scope is *"a frame
  that never becomes an **Envelope**"* — which is broader than *"does not decode"*, and this
  peer had no check for the gap between them: CBOR `null`, an integer, a break marker all
  decode cleanly and none has a `root`. Found only because the arm (f) survival row demanded
  a stream disposition, and an `AttributeError` carries none.
  **The check:** when a probe's input is meant to be rejected by a **parser you own**, assert
  that it was rejected **by that parser** — not merely that the request failed. A payload
  that survives your decoder is testing whatever happens next, and the two are
  indistinguishable from the outside because both answer 400. Cheapest form: drive the input
  at the decoder directly in one row, and keep the wire row for the behaviour.

- **If the claim is about what goes on the WIRE, the row has to read the wire — and a docstring
  is where an unasserted claim gets laundered into a cohort measurement.** ***RATIFIED
  2026-09-14*** *— the "two representations" law with a **claim** and its **evidence** as the
  two, and the first instance where the false claim had already been routed to two sibling
  seats as our data point.* `test_resolution_integrity_k1.py`'s module docstring read: *"go
  refuses by a receive-boundary connection close with no status … **py answers a coded 401 on
  one arm and a coded 400 on the other**, so this implementation's data point is: the coded response is
  reachable."* The 401 arm is true. **The 400 arm was false.** Its row asserts
  `pytest.raises(HashValidationError)` against `recv_envelope` called **directly**, and the
  bridging sentence — *"which the wire boundary renders as that pair"* — is prose nothing drove.
  The serve loop caught the exception, logged at INFO and `break`'d: **a bare close, nothing on
  the wire**, exactly the go behaviour the paragraph contrasts us with. So py argued for a rule
  it did not implement, and go's routed finding was about both of us.
  **The mechanism is that the test was RIGHT about its own subject.** The row measures which
  mechanism refuses the forgery, and it measures it correctly; the docstring then added one
  clause about what reaches the wire, which is a different surface with a different boundary and
  no assertion behind it. **A docstring sits at the same indentation as evidence and is not
  evidence** — and it is the part a routing packet quotes, because it is the part written in
  prose.
  **Two checks.** When a test's docstring makes a claim about a **layer the test does not
  drive**, either drive it or delete the sentence; *"renders as"*, *"which the wire boundary
  turns into"*, *"i.e. a 400"* are the tells. And before quoting your own tree into a packet as
  a cohort-comparable number, **open the row that backs the number and check what it asserts** —
  ours asserted an exception type. Enforcement point:
  `test_decode_boundary_refusal_n4.py`, every row of which opens a socket and reads the frame,
  with the K1 docstring corrected in place (not edited away) so the retraction is legible to
  whoever arrives from the old packet.

- **A race with TWO windows has ONE observable, so closing either window turns the cohort row
  GREEN — and the row cannot tell you the other is still open.** *Candidate, 2026-09-13 — found
  running the cohort number `entity-core-go` asked for, which reddened a row with nothing to do
  with the diff that prompted the run.* `validate-complete.sh python` scored
  `published_root.v5_outbound_dial` **FAIL** — `fetch signature entity: … 404`. The prior number
  was `1644 · 0 F @ b8ee9e5` and the check has not changed in go since their initial release, so
  the row moved at this implementation. **It was not the session's diff:** `published_root.py` was untouched
  and `serving.py`'s only change sat inside `CapTokenScope`, which the `--publish-root` path never
  constructs.
  **The verify cycle is TWO fetches** — `MANIFEST_GET` hands a consumer the head, then it fetches
  that head's signature and MUST verify before walking (§1.1). **Two independent windows produce
  the identical 404:** *consumer-side*, a republish between the consumer's two fetches, because the
  §6.5.6 Amendment 10 recompute replaced the anchor set wholesale; and *publisher-side*, because
  `publish_root` bound the head **before** its signature, so there was an instant at which this peer
  served a head no one could verify.
  **Fixing the consumer-side window alone turned the row green — measured, `0 F`, with the
  publisher-side window still fully open.** That is the entry. A wire row that samples a race is
  evidence about the sample it drew, and *"we fixed it and the gate is green"* is the weakest
  possible evidence about a race.
  **The sibling had both halves and labelled which was primary.** go's `ext/httplive/
  closure_scope.go` carries a bounded `recentSigs` ring **and** *"the publisher now binds the
  signature before the head to close the window"* — with the ring called, in their own words,
  *"the second line of defence."* **We had independently built their backup and not their primary**,
  and no local run and no cohort row could have said so. *(Ours is the reverse of the usual
  direction: the cohort's convergence laws are about a sibling's claim being wrong; here their code
  was simply ahead, and reading it was the whole check.)*
  **Two checks:** when a cohort row reddens on a race, **enumerate every window that produces that
  observable before fixing one**, and read the sibling's fix for which window *they* call primary.
  And the fixture half, a new subject for a standing law: `test_live_closure_scope_follows_the_
  republished_root` drove the **payload** arm of the exact recompute that dropped the anchors — so
  **when a cache is invalidated wholesale, the rows you owe are one per thing the old cache
  CARRIED, not one for the thing the invalidation was written for.**
  Enforcement points: `TestSupersededAnchorsStayServable` — the headline row plus a **control**
  asserting a retired root's *content* stays out of scope, which the tempting over-broad fix (union
  the old closures) fails while passing the headline — and `TestTheSignatureIsBoundBeforeTheHead`,
  a behavioural row observing from inside the emit cascade plus a **structural** source-order row,
  because two adjacent correct-looking `emit(...)` calls read fine in either sequence. Three
  mutations, three correct predictions.

- **Your own SERIALIZER cannot express the attack, because it is conformant — so a probe built
  through it tests a degraded shape and passes.** *Candidate, 2026-09-13, building the K1
  author-forgery probe.* `Envelope.to_dict` keys each `included` entry by the entity's own
  `content_hash`. That is correct of a sender and fatal to a probe: *"file the attacker's
  identity under the victim's hash"* silently became *"the victim's identity is absent"*.
  **Both produce 401 on this peer and completely different answers on a key-trusting one**, so
  the degraded arm would have scored a non-conformant peer **green** while reading as coverage.
  **Found by the mutation, not by re-reading the arm.** Restoring the defect (*trust the wire
  key*) should have made the forgery succeed; it did not, and the un-predicted red row was the
  finding. Second cause in the same probe: the arm swapped the identity but kept the **victim's
  signature**, so it refused on the signature — a second, independent refusal, which is the
  standing *"your fixture is not the discriminating configuration"* shape. Re-signing with the
  **attacker's** key while still declaring `signer = victim` is what isolates the binding.
  **The check:** when a probe forges a wire-level value, ask *which of my own constructors
  normalizes it* — a conformant encoder is a filter between your test and the attack. Build the
  wire form by hand (here a `rekey` map applied after `to_dict`), and **verify by mutation that
  the attack SUCCEEDS when the guard is removed**; a probe that never accepts is not a control.
  Enforcement point: `tests/integration/test_resolution_integrity_k1.py::TestTheAuthorForgery`
  — four mutations, and the one that corrected the probe is documented at `_through_the_wire`.

- **THIRD instance of the mutation-restore trap, with the entry on screen and the rule already
  ratified — and the reason it recurred is that the restore is written as CLEANUP.** *2026-09-13.*
  A `git checkout --` was placed in the same shell invocation as a mutation, on an **uncommitted**
  fix, and took the fix out with the mutation. The file's tests then passed (the tests were
  committed, the source was not), and the loss surfaced only on the next full run, as an
  `ImportError` for a function that had existed twenty minutes earlier.
  **What the existing entry does not say, and this is the increment:** the rule is stated as
  *"mutate a committed file"*, which reads as a precondition to check **once**. It is not — it
  is a precondition on **every** mutation in a session, and a session lands fixes continuously,
  so the same script that was safe at 14:00 is destructive at 14:40 with no edit to it. I had
  committed twice already and treated the rule as discharged.
  **The mechanical form that actually holds:** `git status --short <file>` immediately before
  the mutation, or simply `git commit` first — and **never** put the mutation and its restore in
  one invocation, so there is a moment at which the dirty tree is observable. Cost here: one
  re-apply, no shipped defect, because the full-suite run caught it — which is the argument for
  running the full suite after a mutation pass rather than only the mutated file's tests.

- **A SCOPED test run is a claim about the scope, and this repo's tests live at THREE levels.**
  *Candidate, 2026-09-11 — cost: two real regressions rode four commits.* The session's baseline
  was the full `uv run pytest`; every run after it was `pytest tests/unit tests/integration`, for
  speed. **`tests/` also holds root-level modules** (`tests/test_compute.py`,
  `tests/test_handlers_handler.py`, …), and `tests/test_compute.py` is where two G6 regressions
  sat green-by-omission until the final full run. The narrowing was invisible because the scoped
  run *grew* (4099 → 4178) while the full suite's count is 4534 — **a rising number reads as
  coverage**, and nothing in the output names what was not collected.
  **The check:** re-run bare `pytest` before every commit that touches a shared predicate, and
  when you scope a run, scope it to a *file*, never to a directory that has siblings. The
  charter's own build section says `uv run pytest` for the full suite and the scoped forms are
  documented as *one file* / *one test by name* — the directory form is the one nobody sanctioned.

- **A rule that only makes sense against a stricter core is a rule you cannot test here — say
  so in the test rather than letting it read as covered.** *Candidate, 2026-08-18, building
  §11.6.* Two of §11.6's rules turned out to be unobservable in this peer, in opposite ways:
  - **The write ORDER** (tree first, dispatch index second) exists to close a window in which
    dispatch reaches a handler the tree does not declare. This peer cannot open that window —
    V7 §6.2 already makes the handler entity and its grant dispatch prerequisites, so an
    index-first implementation 403s rather than serves. Implemented as written anyway, because
    the rule is cross-impl and a peer that relaxes §6.2 later inherits the window silently.
  - **Close's ordering** has the same shape from the other side: removing the tree entries
    alone already stops dispatch, so the obvious *"dispatch stops after close"* test passes
    against an implementation that forgets to unregister the index. Found by **mutation** —
    the mutation was caught, but by a different test than the one whose docstring claimed to
    be the sharp one. That docstring was corrected rather than the test moved.
  **The check:** when a mutation is caught by a test you did not predict, the prediction is
  the finding. Write down which test actually discriminates and why the obvious one does not —
  an over-claiming docstring is how a later reader deletes the test that was doing the work.

- **A ruling you already satisfy produces no diff, and no diff produces no test.** *Candidate,
  2026-08-20 — R-27.* All **four** of R-27's clauses were already true here on the day it landed, and
  the same was true at `entity-core-go`. That reads as the cheapest possible ruling to absorb and it
  is the most dangerous one: **the normal forcing function for a test is a behaviour change**, so a
  ruling that demands none leaves the surface exactly as untested as it was before it became
  normative. Two of ours were *correct by accident* in the literal sense — `pin-bindings` is
  non-dispatchable because it falls through to `404 unknown_operation`, which nothing prevents a
  later refactor from routing, and it sits textually beside the two operations that *are* routed.
  **The check when a ruling lands and you already comply:** treat "already matched" as a **finding
  about your coverage**, not as work avoided — enumerate the clauses, and for each ask *what mutation
  would break this, and does anything catch it?* Enforcement point:
  `TestSetResolverConfigPinDeltaRequiresPinCap`'s clause rows (dispatchability, ordering, the
  ordering's *reason*, the byte-identity field-drop), each mutation-verified RED on exactly the
  predicted row — because the prediction is the finding, and here it was right for the first time in
  four attempts across this file's history.

- **A detector is only mutation-verified on the peer you mutated — on every other seat it is an
  unarmed claim.** ***RATIFIED 2026-08-30*** *— the "a control-only fixture is not coverage" law with
  a **cross-impl oracle** as the subject, and the first instance where the blind gate was a
  **sibling's** and we were the seat it read as green.* `entity-core-go`'s
  `auto_version.burst_convergence_no_capture_loss` is the wire detector for the last-burst-write
  loss. It is impl-agnostic **by construction** — its oracle is REVISION §6.1 `status.pending`, a
  spec field — and go verified its teeth honestly, by reverting the go fix and watching it go RED.
  It then reported **py PASS** and **rust FAIL**. Measured here: **the check cannot see a capture
  loss on a py peer at all.** With auto-version capture stopped outright by mutation, py still
  reported **16/16 PASS**; with the `pending` fix below, the identical mutation FAILs at the 8s
  settle window. Six clean runs PASS either way, so nothing about the green was suspicious.
  **The mechanism, and it is the reusable half.** `pending` was computed under `if local_hash:` —
  a guard that reads as a null-check and is a **ruling on the absent case**, so 0 meant two opposite
  things: *fully captured* and *captured nothing*. The detector bursts at a **freshly generated
  random prefix**, so a peer that captures nothing for that prefix never mints a head, answers 0,
  and passes the check whose entire purpose is that loss. This is the same shape as the
  `min(binding.ttl, local_max)` entry — a binary operator with no arm for the absent case — arriving
  as an **oracle** rather than an authorization control, and our fixtures sat on the arm with an
  answer exactly as they did there: `TestStatus` covered *(empty tree, no head)* → 0 and
  *(entities, head)* → >0, and never *(entities, no head)*, which is the only combination the guard
  decides.
  **`entity-core-go` carries the identical guard** (`if !headVal.IsZero()`, `ext/revision/status.go`)
  — so this is a blind spot in the **shared** oracle, not a py-vs-go divergence, and go's own teeth
  check could not reveal it because the go bug leaves a head behind. **A verified-RED mutation on
  one implementation licenses a claim about that implementation and nothing else**; the oracle being
  a spec field makes the check *portable*, which is not the same as *armed*.
  **What this does NOT license, stated because it is the tempting over-read:** py's PASS still rules
  out the *partial* shape (head exists, a later write uncaptured) — that arm was armed all along.
  The unmeasured half was total capture failure. **And it reframes rust's FAIL rather than excusing
  it:** a peer can only FAIL this check by having a head *and* uncaptured paths, so rust's
  `pending=3` is not reachable by the blind path and their finding stands as measured.
  **The checks, in the order they are cheap:**
  1. **When a sibling's gate reports you green, mutate your own peer until it goes red before you
     accept the row.** One mutation, one rebuild. A cross-impl check is a claim about your peer that
     someone else armed against theirs.
  2. **When a check's oracle is a spec-defined count, ask what that count answers in the state where
     the subject is absent** — and if the answer collides with the healthy value, the check is blind
     in exactly the state it exists to detect.
  Enforcement point: `tests/unit/test_revision_status_pending_oracle.py` —
  `test_live_paths_with_no_head_are_uncaptured_but_pending_reports_zero` (the arm nothing drove),
  the empty-tree control that keeps it a count rather than a flag, and the head-arm teeth row.
  *The teeth row's first draft asserted `pending == 0` right after `commit` and was wrong (measured
  1: commit writes the head pointer into the live tree, which the new version does not contain) —
  recorded because `test_status_after_commit` had already skipped that count for the same reason,
  and the prediction being wrong is the finding.*

- **A gate that skips when its dependency is absent has never told you it passes.** *Candidate,
  2026-08-21 — found incidentally, and it had been red since the initial public release.*
  `tests/integration/test_cross_impl_publish_fetch.py` is the headline Go-publishes→Python-consumes
  byte-equality drive. It `skipif`s cleanly when the Go toolchain or the sibling checkout is absent
  — deliberately, so a Python-only runner is not blocked. On **this** host both are present, and it
  **fails**: `scripts/fetch_published_fixture.py`'s `PINNED_ROOT_HASH` is
  `c0c1c2c3…dcdddedf` — the literal byte sequence `0xc0..0xdf`, a **placeholder that was never filled
  in**, against a fixture that actually serves `af1c9f6b…`. Bisected to session start and to the
  squashed release commit; it has never passed in visible history.
  **The shape:** *skip-on-absence* + *a dependency almost no runner has* = a check that reports
  green by not running, forever, and whose first real execution is a surprise. `AGENTS-STANDARD`
  already says **a skip counts as a failure**; what this adds is that the rule has to be applied to
  the *conditional* skip, which is the one that looks principled. **The check:** for every
  `skipif` on an external dependency, ask *when did this last actually run?* — and if the answer is
  "unknown", run it once on a host that has the dependency before trusting anything it guards.
  **Was deliberately left unfixed at filing:** the correct pin is not derivable from either tree
  (neither hash appears in any `.md` in `entity-core-go`), and **updating a pin to whatever the code
  currently emits is how a pin stops meaning anything** — that would convert a loud placeholder into
  a silent tautology. Routed to core-go with the measured value instead.
  ***CLOSED at `c27b07b`.*** `PINNED_ROOT_HASH` is now `af1c9f6b…cdd9ab` and the row **passes on a
  host that has the Go toolchain and the sibling checkout** — re-measured 2026-08-30, 2 passed. The
  resolution is the part worth keeping: the pin was *not* set by copying what our code emits. go's
  own consumer (`cmd/fetch-published-fixture/main.go`) verifies the signature and then only
  **prints** the root, so there was no upstream table row to mirror and never will be — which is
  why the slot was stubbed in the first place. Ours is the stricter of the two checks and the only
  one that would notice Go's tree-root computation moving under a fixture whose content did not
  change, so the pin is load-bearing *here and nowhere else in the cohort*, and the call-site
  comment says so. **A pin with no upstream mirror is not thereby a tautology — it is a pin whose
  justification has to live at the call site**, and that is the distinction the original entry
  could not yet draw.

- **A fix that moves a refusal earlier retires the seam an existing test was standing on — and the
  stale row keeps passing for one release if the statuses happen to differ.** *Candidate, 2026-09-01,
  found by running the full suite rather than the new file.* PD-1h moved the foreign-namespace
  refusal from §5.2 authorization (403) to §1.4 canonicalization (400).
  `test_authz_peers_dimension.py::TestOverARealConnection` had two rows driving that seam: the one
  asserting `foreign == 403` failed loudly, which is how the seam-move was found — but its sibling
  asserted `foreign != 403`, and **that row passed, silently, now measuring nothing at all**. A
  negative assertion survives the very change that empties it. The class is broader than this fix:
  **when a refusal changes layer, every test written against the old layer is either a loud failure
  or a passing row that has stopped discriminating, and only the first kind tells you.** So the move
  is: grep for the *old status* across the suite, not for the function you changed. Here the honest
  outcome was that the `peers` dimension is no longer wire-observable at all (core-go's PD-1d #2
  reached from the other side), so the rows were **re-pointed at the gate and relabelled** rather
  than deleted — a reader who finds the class gone has no way to learn the seam moved. The
  re-pointed wildcard row is now the load-bearing one: it drives a request the grant *permits*,
  which is the case a peer with only an authorization path gets wrong, and the case the old row
  could not express.

- **A control-only fixture at a call site is not coverage — and the spec's own example is
  usually the control.** ***RATIFIED 2026-08-19*** *— the "matcher gains a call site" law
  (SA-PY-12) arriving from the coverage side, and the second instance of a test set whose only
  row cannot discriminate the thing it names.* `name_constraints` (§6a.9.1) was pointed at
  §4's matcher in `c65bfe2` and the choice was filed as SA-PY-14 — **correctly**, and the
  ruling adopted it (v1.15). What did not land in the same commit was a row that could tell
  the two candidate matchers apart. The only `name_constraints` test in the repo used `*.lab`,
  which is the example the spec itself carries, and it is **grammar-identical under every
  candidate reading** — so a mutation of the call site to `fnmatch` left the suite green. Arch
  names that same example as the reason the divergence *survived upstream review*, which is
  the tell: **when a spec gives one example for a field, assume it was chosen to be readable,
  not to discriminate.**
  **The check:** after picking a semantics for an under-defined field, write the row that
  fails under the *other* reading, at the call site, in the same commit — and run the mutation
  rather than predicting it. Here the prediction was wrong twice in one pass and both
  corrections went into the docstrings: row 4 (`a[b`) discriminates a `path.Match`-family impl
  (which errors) and a later write-time validator, but **not** Python's `fnmatch`, which
  treats an unterminated `[` as a literal exactly as the ruled grammar does; and the
  "one matcher" identity test asserted two *other* functions' behaviour and never reached the
  admission site at all. Enforcement point:
  `test_registry_ttl_and_dispatch_grammar.py::TestNameConstraintsGrammar`, whose identity row
  reads the admission function's own source — and whose first draft failed on the call site's
  **comment** explaining that it used to be `fnmatch`, the same prose-inflates-a-code-gate
  shape as `entity://` in docstrings. A gate that cannot tell a sanctioned mention from a
  smuggled call is not a gate.

- **When a new rule turns your whole suite red at once, read the fixtures before the rule.**
  *2026-08-18, implementing registry D11/D12.* §6a.9.2 D11 refuses a live issuer policy with
  `default_ttl: null`. Landing it failed **35 of 63** registry tests in one run — and the
  correct reading of that is not "the rule is too strict", it is *every helper in the suite
  had been arming the one policy shape the spec forbids.* The whole registry surface — layer-1
  proof, replay defense, the pending queue, live-wire registration — had only ever been
  exercised against a registry that could mint nothing but bindings §6a.3 rejects. Nothing
  looked wrong because **no test read the `ttl` a binding ended up with**: the field was
  carried, never asserted, so the invalid value rode through every green run.
  Same law as the two-representations entries below, inverted — there the tests covered one of
  two forms; here they covered *only* the invalid one. **The check when adding a validity rule:
  count how many existing tests construct the newly-invalid form. A large number is evidence
  about your fixtures, not about the rule** — and the interesting question is which assertions
  should have caught it (here: any that read the minted binding's lifetime).
  **Repeated the same day with `max_ttl` (v1.11): 14 tests armed the newly-invalid form.**
  Lower than 35 only because the D11 pass had already funnelled them through two helpers —
  which is the useful part. *The count is a measurement of your fixture centralization as much
  as of the rule*, so a second rule on the same entity is the cheap check that the first pass
  actually consolidated rather than patched call sites. And the refusal rows for D11 were given
  a **valid** `max_ttl` so their `400` stays attributable to `default_ttl`: when two rules gate
  one write, every rejection test must satisfy the rule it is not about.
  **A rule can also invalidate the test that proves a different rule.** `set_issuer_policy`'s
  replace-whole test demonstrated "absent means unset" by dropping `default_ttl` — the exact
  field D11 makes undroppable. The rule was unchanged; the field carrying its demonstration
  had to move. **When a MUST lands on a field, grep for tests using that field as an
  *example* rather than as their subject.** Enforcement points:
  `test_reg_set_issuer_policy_null_default_ttl_400` (D11, with the not-stored read-back) and
  `test_reg_null_ttl_stored_policy_fails_closed_403` (D12, seeded by direct tree write since
  D11 now refuses the storable path), each with a teeth control beside it.

- **Mutate a *committed* file, or you will `git checkout` your own work.** *2026-08-18, cost:
  re-applying a finished change.* The mutation discipline (§5.2b.1 — a mutation nobody runs
  is a claim) says disable the fix and watch the test fail. The restore step is the trap:
  `git checkout -- <file>` restores **the last commit**, not the pre-mutation state, so
  mutating a file whose feature is still uncommitted deletes the feature along with the
  mutation. Commit the change first, then mutate, then restore — or keep the mutation in a
  patch you reverse by hand.
  ***THIRD instance, 2026-09-11, with this entry on screen*** *— which is the finding, because
  "be careful" has now failed three times.* The new half is **where the restore lives**: the
  mutation and its `git checkout --` were written as one shell invocation (mutate → run →
  restore), so there was **no moment between them at which the dirty tree was observable**. The
  fix had passed its tests, it had not been committed, and the restore took it out along with
  the mutation — invisible until a `grep` for the identifier came back empty two steps later.
  **The rule is structural, not behavioural: a mutation script MUST NOT contain its own restore
  unless the file is committed.** Either commit first (then the restore is exact), or reverse the
  mutation by re-applying the inverse edit in a separate step you can see fail. Cost here: the
  fix was re-applied from the same script and the commit amended, so nothing shipped wrong — but
  the tests were committed alongside the REVERTED source for one commit, which is a state that
  reads green on the tests it was written to fail.

- **A prescribed VECTOR is a claim that it discriminates, and the two vectors a row's author writes
  are the two on which the readings agree.** ***RATIFIED 2026-09-10*** *— third instance of the
  compose-discriminator law (`F67`'s confused deputy, the `EXTENSION-TREE` Appendix A row ordering),
  and the first where the non-discriminating pair was prescribed by **arch** as a check-set
  requirement.* F68's ruling asks every seat for two vectors: **two targets** → `ambiguous_resource`,
  and **a lone self-excluded target** → `path_required`. Both correct. **Both passed by a peer that
  still ships the bypass**, because the composition has two authorities — *arity* and *identity* —
  and each vector exercises only the first. The discriminator is the **ordered mixed** input,
  `targets=[victim, authorized]` / `exclude=[victim]`: effective arity is 1 under every
  implementation, so a peer that reduces the set to decide the count and then indexes the **raw**
  list answers both prescribed vectors correctly and acts on the target the authorizer skipped.
  **What makes this instance worth the entry rather than a repeat:** the same input is also the row
  **`entity-core-go` currently fails in the opposite direction** — go authorizes every raw target
  (`core/capability/check.go:204`), so it *refuses* a request the ruling makes valid. One input,
  three seats, three different answers, and **no vector in the set reaches it**. A ruling that
  licenses one seat's divergence as *"stricter, safe direction"* is describing the refusal arm and
  not the accept arm; strictness on an accept path is non-conformance.
  **The check:** when a ruling hands you its vectors, ask *what does each one hold constant?* — and
  if every vector holds the same dimension constant, the set cannot see a fix that only moves that
  dimension. Then assert the **identity** of the surviving value, not only its count.
  Enforcement point: `test_effective_resource_target_set_f68.py` row **F-2**, beside
  `TestArchsTwoVectorsCannotDiscriminateAlone` — the arity row kept and **labelled as the
  non-discriminator**, because four rows in a class read as four rows of coverage unless one of them
  says otherwise. Four mutations, four correct predictions; the precise one (drop the rebind, keep
  the import) is what showed the structural row was grepping for an identifier the import line
  already satisfies.

- **A new gate on an argument that gets normalized is a gate on the wrong side of the
  conversion — and your fixtures are all on the arm where the conversion is a no-op.**
  ***RATIFIED 2026-09-03*** *— second instance of the §5.2 `target_peer` shape, and both were
  caught by a sibling's probe rather than by us.* Building row 4's refusal for
  `system/type:compare`, `_unresolvable` resolved the **raw** `type_a`/`type_b`, while
  `op_compare` resolves through `_normalize_type_lookup` — which accepts a bare name
  (`app/user`), a peer-relative path (`system/type/app/user`) and an absolute one. So every
  prefixed form read as unresolvable and answered `404` for a type that exists.
  **The two instances are the same defect in two languages of itself:** there, a new
  authorization check derived `target_peer` *inside* `_resolve_for_dispatch`, after
  `extract_handler_path` had stripped the peer segment. One parameter name, two
  representations, and the check standing before the conversion instead of after it.
  **And in both cases the local test passed because it handed the function a value production
  never gives it.** Here every fixture in the class used a bare name — *including the teeth
  control*, which passes `system/type` — so the whole class sat on the arm the normalizer does
  not change and could not fail. That is the *"two readings that agree everywhere your fixtures
  live"* law with a **normalizer** as the thing being agreed about, and the direction is not
  random: **a fixture author already holds one representation, and it is always the short one.**
  **The check:** when you add a gate to a function, find the conversions between the parameter
  and the value the *existing* logic reads, and write a row per representation — starting with
  the one you did not type. `git grep` the parameter name for a `_normalize`/`extract`/`canon`
  call on the path between the two. Enforcement point:
  `test_type_operation_error_taxonomy.py::test_a_resolvable_type_in_the_PREFIXED_form_still_answers_200`
  plus its absent-type mirror, so a fix that stops checking cannot pass the first.

- **The control that makes a measurement attributable is also what stops it covering the
  neighbour.** *Candidate, 2026-09-03 — 0.8.2.6 Q1, and it is the row rust asked for on exactly
  this ground.* CE-1's rows target the responder's **own** namespace deliberately, so §1.4's
  address gate cannot be the refusing mechanism and the 401 attributes. go's probe carries the
  same precaution for the same reason. **Consequence: nothing in the cohort drove the foreign
  arm, and this peer answered `401 authentication_failed` for every pre-establishment address**
  — which is precisely the *"a peer that fixes CE-1 by relabelling its catch-all passes every
  own-namespace row and fails only this one"* shape, live in our tree one commit after landing
  CE-1. **When a test documents a control as protecting attribution, the case it excludes is
  owed a row of its own**, and the two must be asserted as *different* answers (ours is
  `test_the_foreign_arm_and_the_local_arm_do_not_collapse`) — a peer answering one code to both
  inputs has one gate, not two.
  **And the mutation run found the same asymmetry in the test file itself:** disarming the
  address gate reddened two rows; removing `uri=` from the **HTTP** call site reddened nothing,
  because the foreign rows were TCP-only. The refusal was shared and the *coverage* of it was
  not — the two-hand-rolled-copies shape reappearing on the test side one commit after the code
  side closed it, on the boundary no cohort probe dials.
  **Second half, and it is a correction of mine:** the other routed row —
  *"unauthenticated post-handshake `ping` must be served"* — is **not** a defect here, and the
  first draft of its test said it was. Driven against a **hello-only** socket it gets `409`,
  which looked wrong against the summary. The ruling's own argument is *"by the time the
  connection is established **both peers have authenticated** (§4.6)"*: the subject is a
  **frame-level** unsigned ping on a **fully established** connection, which we already serve.
  **Two senses of *unauthenticated*, and the one-line summary is true under both** — the
  standing *"open the ruling, not the packet that tabulates it"* rule, this time reaching a
  summary **arch wrote about its own ruling**. Both arms are pinned now, the half-open one with
  its reasoning and filed as SA-PY-35, because a later reader "completing" Q2 from the summary
  would serve a keepalive to a peer that has proved nothing.

- **A mutation that reddens NOTHING is a finding about the code, not a shortfall in the test —
  and the usual culprit is a defensive arm that already answers the same thing.** ***RATIFIED
  2026-09-09*** *— second instance in a different shape, and the two shapes want **opposite**
  remedies, which is the part the candidate could not yet say.*
  **Second shape, 2026-09-09, building PD-2's presented-authority arm.** Four verifications, four
  mutations. Two reddened the predicted row. **Two reddened nothing:** disabling the `granter`
  check and disabling the `grantee` check both left 15/15 green. Asking *what else answers this?*
  found, in each case, a **legitimately independent** second refusal rather than a dead arm:
  - the third-party-minted capability the granter row drove is *also* rejected by chain
    verification, whose root check runs in the target's frame;
  - the grantee row left the third party's identity out of the bundle, so `grantee` did not
    **resolve** — a weaker and different refusal than a *mismatched* grantee.
  **So the remedy was the fixture, not the code.** The configuration that isolates the granter
  check is a chain **rooted at the target** whose leaf was delegated on to a third party:
  chain-valid, leaf granter not the target, and nothing else refuses it. Both mutations now
  redden exactly one row.
  **The discriminator between the two remedies, which is what ratification adds:** ask whether
  the second path refuses **the same input for the same reason** or **a different input for a
  different reason**. Same-and-same (the `adopt` shape) is redundancy — delete the arm, because
  the next seat will delete the load-bearing one instead. Different-and-different (this shape) is
  defence in depth, and the finding is that **your fixture is not the discriminating
  configuration** — it is satisfying two refusals at once, so it can never tell you which one is
  doing the work. The tell is cheap: if you can describe an input that the *other* path accepts,
  the arm is live and the fixture is wrong.
  **And the non-discriminating rows are kept and labelled**, not deleted — a reader who finds
  four rows in a class counts four rows of coverage unless one of them says otherwise.
  *(Original candidate, 2026-09-04, landing the type-op alignment:)* The new `404 type_not_found` gate went onto five
  operations and each got a mutation. `converge`'s unarming reddened the two predicted rows;
  `adopt`'s reddened **nothing — 33/33 green with the gate deleted**. The reason is not a weak
  assertion: `op_adopt` raises `ValueError` for exactly one cause, the `except ValueError` arm
  routed it to the same `_type_not_found`, so **two independent paths produced one wire answer**
  and no single mutation could distinguish them.
  **Why the standing laws do not already cover it.** The mutation discipline says *a mutation
  nobody runs is a claim* — this one ran. The prediction rule says *when a mutation is caught by
  a test you did not predict, the prediction is the finding* — nothing caught it, which is the
  case that rule has no arm for, and the tempting reading is *"my row is too weak, strengthen
  it."* **That reading is wrong here and it is wrong in the expensive direction**: it sends you
  to write a sharper assertion for a gate that is not doing any work, and leaves the duplicate
  path in place, where the *next* seat deletes the arm that was actually load-bearing.
  **What it is a shape of:** the two-representations law with **control-flow paths** as the two
  representations. It is invisible to review for the ordinary reason — both paths are correct,
  and a reviewer checking that each produces the right code finds nothing wrong at either. It
  is invisible to the *mutation run* for the interesting reason: the run's whole method is
  single-point disablement, and redundancy is precisely what that method cannot see.
  **The check:** when a mutation fires on nothing, ask *what else answers this?* before touching
  the test. If the answer is a `try`/`except` or a fallback the new gate now precedes, the arm
  is dead by construction — delete it, and let the gate be the only path. Keep a fallback only
  where it answers a **different** status for a **different** cause, which is exactly why
  `converge`/`reconcile` keep theirs and why their mutation fires.
  Enforcement point: `_op_adopt_dispatch` has no `except` arm at all, with the measured 33/33
  green recorded at the call site so a later reader restoring it "for safety" is told what it
  costs; the row that now discriminates is
  `test_an_unresolvable_type_is_404_type_not_found[adopt]`, re-verified RED.

- **Two defects that cancel inside one tree are invisible to that tree's entire suite — and the
  pair you are most likely to own is a lenient RECEIVER plus a lax SENDER of the same field.**
  ***RATIFIED 2026-09-06*** *— the two-representations law with a **protocol layer boundary** as
  the thing represented twice, and the first instance where our own SDK and our own peer were the
  two halves. Filed as SA-PY-41, ruled the next day at 0.8.2.11 §6.3.*
  `EntityClient._put` sent `{"type", "data"}` — two of `core/entity`'s three required fields — and
  `system/tree:put` fell through to `Entity.from_dict` and minted the third. Each defect is the
  other's cover: the SDK's omission never surfaces because the peer supplies it, and the peer's
  authoring never surfaces because nothing local omits the field on purpose. **4289 tests, ~90
  driving `put`, and not one could fail** — a round-trip test asserts the value the caller gets
  back, and that value was right the whole time.
  **The tell is structural, not behavioural, and it is the reusable half.** A compensating pair
  needs *one tree containing both roles* of a wire contract. This repo carries the SDK and the peer
  in-tree (deliberately — see "Project structure"), so **every field on every request we both send
  and serve is a candidate**, and the isolation the tier gates give us is about *imports*, not about
  this. rust has the identical shape at the identical field and did not see it either; go, which
  had only the receiver defect, was the seat that could not help finding it.
  **The check, and there is only one that works:** for a field your own code both **emits** and
  **admits**, the discriminating test is one where the other end is *not yours*. A same-tree test
  cannot distinguish "we agree with the spec" from "we agree with ourselves" — the standing
  `entity-core/7.0` shape (*our constant against our constant*), now with a **required field's
  presence** as the constant. Enforcement points: `test_sdk_l1_operations.py::
  TestTheSDKConstructsTheEntity`, whose rows read the **request** rather than the result and whose
  last row drives the peer's refusal of the old shape so restoring either half alone fails; and
  `tests/interop/test_go_peer_tree_put_decode_predicate.py::test_our_own_sdk_can_now_put_to_a_go_peer`,
  which is the same assertion inverted at the boundary and is the only row in either repo that can
  see the SDK half at all.
  **Two corollaries earned landing it.**
  1. **A ruling that names two layers has a landing ORDER inside your seat, and getting it wrong
     breaks you rather than the cohort.** Sender-side construction first, receiver-side strictness
     second — the reverse leaves your own SDK talking to your own now-strict peer. Arch stated it;
     it is worth restating because *the receiver fix is the one that reads as "the conformance
     work"* and is therefore the one a seat reaches for first.
  2. **Fixing the receiver is not fixing the seat: census every SUBMITTER, including the ones no
     SDK reaches.** Ours were compute's `store` builtin (in-process, dispatches to `system/tree:put`
     with a hand-built dict) and `system/storage:write`'s wire callers. A grep for the *operation*
     finds them; a grep for the SDK method does not.
  *And the count is the fixture measurement, again: **10 of 4289** tests armed the newly-invalid
  form and one asserted it as the contract, docstring and all. A rule landing on a field you have
  never asserted turns your fixtures into the finding.*

---

## A ceiling test that only denies passes against no ceiling at all (2026-10-01)

Writing the `0.8.3.2` `serve_bound` vectors, **three separate fixture mistakes each produced
the same symptom: every check denied, the negative rows passed, and the mechanism was
untested.** All three were caught by a positive row and none by a negative one.

1. **A hand-written placeholder peer-id.** §5.4 canonicalization validates the peer segment,
   so `/2KTestPeerIdForServeBound…/app/thing` matched nothing — the authorization never ran.
2. **`*` used as though it spanned segments.** It is **one** segment. `/{peer}/*` does not
   cover `/{peer}/app/thing`, so the "wide" grant in the fixture was narrower than the subject.
   `/*/*` is the universal form (and what §6.2's default self-grant uses).
3. **The spec's literal grant nesting.** §6.3's pseudocode writes `{data: {grants: …}}`; this
   peer's `check_path_permission` takes the grant **body** (`{grants: …}`) — `ctx.handler_grant`
   is already the entity's `data`. The nested form read an absent `grants` and denied.

The third was not just a fixture bug: the **implementation** had it too. `serve_bound` returned
the spec's nesting, so a declared `max_scope` would have refused the caller it was meant to
permit. **A deny-only file would have shipped that.**

**The rule, and it is specific to authorization rows:** a check that returns a boolean has a
failure mode where *everything* is `False`, and that mode satisfies every negative assertion in
the file. **Every class asserting a refusal owes a positive row in the same configuration** —
not a separate happy-path test elsewhere, but the same grants and the same frame, differing
only in the subject. Otherwise the file is consistent with the authority never being read.

### Mutation-check the direction that *widens*, not only the one that breaks

Across this session's units, two rows passed their first mutation and should not have:

- A keepalive row asserting *"a loop's own ping is not activity"* did not fail when the
  mutation **made** it activity — because the counterpart never answered the ping, so the
  mutated line never ran. The row was measuring a connection that was already being torn down.
- The same file's teardown row budgeted `interval × (max_missed + 3)` and never reached
  `max_missed`, because each miss costs `interval × jitter + timeout`. A timing budget that
  omits the per-attempt timeout stops short of the state it is asserting about.

**Both were only visible by mutating and watching the row stay green.** Run the mutation; a
vector that passes before the fix is not a vector.

⚠ **Never `git checkout <file>` to undo a mutation.** It reverts to `HEAD`, which discards
every uncommitted edit in that file — it cost a full re-do of five edits to `handlers/connect.py`
in this session. `cp <file> /tmp/x.bak` first, mutate, then `cp` back.

- **`Connection.connect` STARTS A READER TASK, so a row that hand-builds an envelope and then
  calls `recv_envelope(conn.reader)` races it — and the symptom reads as a peer fault.**
  *Candidate, 2026-10-15.* `RuntimeError: readexactly() called while another coroutine is
  already waiting for incoming data`, raised from the session transport, looks like a
  transport defect and is a harness defect. Several older rows use that pattern and pass by
  winning the race. **Use `tests/session_helpers.open_established` for anything hand-built**:
  it drives the channel and `authenticate` by hand and starts no demuxer. The capability the
  row needs is in the authenticate response — `find_included(result.data.token)`, plus the
  signature and the granter identity for its chain. `tests/integration/test_carried_request_draft3.py::_established`
  is the helper.

- **AN ORDERING ROW NEEDS A REFUSAL THAT IS ACTUALLY REACHABLE, and "out of scope" is not one
  on this peer.** *Candidate, 2026-10-15.* Three §5.2-order rows needed a request that the
  authority steps would refuse. The obvious constructions do **not** refuse:
  `path="../../elsewhere"` with `operation="write"` is **inside** the default session grant,
  and a handler path nobody registered still resolves — this peer registers `*` and `system/*`
  as catchalls, so the walk finds a handler and `handlers: ["*"]` covers it. Both make the row
  pass **vacuously**. What works: **present a capability whose `grantee` is another
  identity** (§5.2's chain step refuses it whatever the policy grants), which is also the
  construction the lent-authority row needs, so one shape serves both.
  ⚠ And when you break a signature to test an order, **rebuild the signature entity so its own
  `content_hash` is right** — mutating `data` in place leaves a mis-keyed `included` entry and
  the admission boundary answers `400 hash_mismatch` before §5.2 runs at all. The row then
  reads as measuring the refusal order while measuring the hash gate.

- **A STUB THAT DRIFTS FROM THE REAL SIGNATURE READS AS "NOTHING HAPPENED" ON ANY PATH THAT
  SWALLOWS EXCEPTIONS.** *Candidate, 2026-10-15.* `_reject_request_with_error` catches
  everything by design (it is the path that keeps a bad request from tearing the connection
  down). When §3a added a keyword to `_send_locked`, the test's three-argument capture stub
  raised `TypeError`, the handler swallowed it, and the row failed as *"nothing was sent"* —
  pointing at the peer rather than at the stub. **Fix the stub AND assert the new argument**,
  so the stub is a check rather than a silencer:
  `tests/integration/test_connection_robustness.py::test_reject_request_with_error_answers_execute`
  now returns `(envelope, request_hash)` and asserts both.

- ⭐⭐ **A FIXTURE WHOSE DOCSTRING NAMES THE WIRE SHAPE WHILE IT WRITES SOMEWHERE ELSE IS WORTH
  MORE THAN THE DEFECT IT HIDES.** *2026-10-29, companion item 11. Enforcement point:
  `tests/integration/test_registry.py::_carry_proof` returns the `included` map and every call
  site passes it to `_call(..., included=...)`.*
  `_sign_into_store`'s own docstring said *"the shape that arrives in the request envelope's
  `included`"* — and it put the registry ownership proof in the **content store**. Companion
  item 11 then ruled the proof `included`-only (*"the issuer holds no request before it
  arrives, so `keep` cannot have stored the proof ahead of it, and the only pointer copy would
  be a write the core says not to grant"*) and **forty-five rows went red at once.** Every one
  had been exercising a road the rule removes, and the docstring is why nobody looked.
  ⚠ Two of the forty-five were rows whose whole subject is the proof's absence
  (`..._wholly_unsigned_rejected_401`), and a mechanical sweep adding `included=` to the next
  `_call` after each fixture call **armed them with a proof**. A rewrite of a fixture's
  contract needs the negative rows read by hand.

- ⭐⭐ **A HANDLER'S DECODE IS THE ONE LAYER NO IN-PROCESS ROW CROSSES.** *2026-10-29, core C
  item 3c. Enforcement point:
  `tests/integration/test_a_removal_answers_and_keep_is_a_wire_operation.py::test_keep_takes_its_two_members_as_bare_data_maps`.*
  `system/signature:keep`'s two members are typed `{type_ref: …}`, which carries the referenced
  type's **`data` map** and not a `{type, data}` wrapper. The handler read them as entities, so
  **all nine `signature_keep_*` gate rows failed** against a 5,823-green local suite. Every
  local row called `keep_signature` directly — correctly, because the entity is the *rule's*
  shape — so the decode was untested by construction.
  **The rule: when a rule's helper and its handler take different shapes, the row that matters
  drives the handler.** Same family as *a fixture that hands a handler a better-formed value
  than the wire does is not a test of the wire path*, with the better-formed value supplied by
  the production helper rather than by the test.

- ⭐⭐ **A CONTROL FAILING IS A REPORT ABOUT THE FIXTURE, NOT ABOUT THE RULE UNDER TEST — AND
  READING IT THE OTHER WAY COSTS A ROUND.** *2026-10-29.*
  Two gate rows failed on one defect (the entitled-signer keep was on IDENTITY's handler, not
  the substrate's). The louder was not the keep row: it was
  `attestation_unsigned_supersession_does_not_kill`'s **control** — *"A, created with its
  attester's signature, is not valid."* That row is about **item 15**, liveness and verified
  successors, and its subject simply did not verify — so the available reading was *"item 15 is
  wrong"* while **item 23** was the whole defect.
  **The move: when a row fails on its control, fix the control's premise before reading
  anything into the row's subject.** A control's job is to make the subject measurable; a
  broken one measures nothing, in either direction.

- **A FIXTURE THAT WRITES WHAT THE READER READS AGREES WITH THE READER AND PROVES NOTHING.**
  *2026-10-29, companion item 21. Enforcement point:
  `tests/integration/test_relay.py::_seed_inbox_relay` uses `invariant_signature_path`.*
  The inbox-relay fixture bound a **destination's** declaration signature at
  `system/signature/{hex}` — peer-relative, so it normalized into the **relay's own**
  namespace, a slot claiming this relay signed the destination's declaration. The resolver read
  the same wrong slot, so the pair agreed and all twenty-four rows passed.
  ⚠ **And fixing the namespace made the forged-signature row green for the wrong reason:** the
  forgery, filed under the attacker's own name, is now refused by the **locator** (nothing at
  the destination's pointer) rather than by the math. Fail-closed either way, and the row is no
  longer about the defence it names. **Relabel the forgery's `signer` to the expected one** so
  it sits exactly where a genuine signature would and is refused by verification.

- **A PARAMETRIZE VALUE GOES IN THE TEST ID, SO BUILD IT LAZILY AND KEY BY NAME.**
  *Candidate, 2026-10-29.* An over-the-read-limit WebSocket frame as a `parametrize` value put
  65 KB of masked bytes into the test id: one assertion failure rendered as a screenful of hex
  and buried the one line that mattered. `{"name": lambda: build()}` plus
  `@pytest.mark.parametrize("name", sorted(...))` costs one indirection and keeps the id a
  word.

- **AN "EXPIRED" FIXTURE INSIDE THE 30 S SKEW ALLOWANCE IS A VALID CAPABILITY, AND THE ROW READS AS A LIVE DEFECT.**
  *2026-11-15, item 5. Enforcement point: the fixture comment in `test_standing_capability_verified_item5.py`.*
  `expires_at = now - 1_000` dispatched, and the first reading was "the verifier ignores expiry". Tracing it (A1)
  found `DEFAULT_SKEW_MS = 30_000` in `capability/temporal.py`: §5.2 admits a link up to `S` past its end. An expiry
  fixture has to sit outside the skew, and so does a `created_at` meant to be safely in the past.

- **OUR OWN SDK WAS THE FIXTURE THAT HID A LEAK: A CLIENT WE SHIP IS EVIDENCE ONLY ABOUT THE PATH IT TAKES.**
  *2026-11-20, G-20c-3. Enforcement point:
  `tests/integration/test_subscription_handler.py::TestThePatternIsTheResourceNeverAParam`.*
  The subscribe handler read the pattern from `params` before the authorized resource. Every SDK, CLI and integration
  row passed, because `entity_sdk.subscription.subscribe` sent the pattern **only** in `params` and no resource at
  all — so the SDK depended on the leak, and fixing the handler first broke our own client. **A row driven through our
  SDK proves the SDK's request shape works; it proves nothing about a request shape the SDK never sends.** Write the
  hostile shape (the param disagreeing with the resource) directly at the handler.

- **A MUTATION REVERTS ONE FIX, NOT EVERY FILE THE FIX TOUCHED.** *2026-11-25.* Reverting `fastcdc.py` and
  `reverse.py` together, to show the chunk-size rows red, left `chunking.py` calling a `check_target_size` that no
  longer existed. Every row went red, controls included, which proves nothing. Revert the one behavioural change
  (`reverse.py` alone: CS-3 and CS-6 red, controls green) and read the controls. A mutation run where a control fails
  has broken the build, not exposed the defect.

- ⭐ **ON LOOPBACK A SMALL WRITE NEVER BLOCKS, SO A ROW ABOUT A COUNTERPARTY THAT STOPS READING PASSES WITH THE DEFECT
  IN PLACE.** *2026-12-03, go `ROUTING-2026-12-03-a-…` P-03a-1. Enforcement point:
  `tests/integration/test_before_establishment_42a.py::test_a_refused_session_ends_when_the_initiator_never_reads`.*
  A refusal and a `CLOSE` are a few hundred bytes, and the kernel takes them whether or not the far end reads. The row
  replaces the responder transport's socket with one whose `send` always raises `BlockingIOError`, and leaves the
  rest real. That is the asyncio analogue of go's `net.Pipe`. It is parametrized with the buffer limit at 0, where
  the write blocks, and at the default, where the write is buffered and teardown's `wait_closed()` hangs. ⚠ **A
  hanging row is not a failing row.** The first version timed out client-side and then hung in `peer.stop()`, waiting
  on the stuck handler. The row now aborts the transport in its `finally`, so the regression shows up as a red row.
  ⛔ **The defect itself: asyncio's `close()` FLUSHES.** With bytes unsent, it waits for them. So a deadline that
  calls `close()` cannot end a write the counterparty never reads. Use `SessionStream.end_now()`, which closes and
  then aborts if anything is still buffered.

- ⚠ **A FIXTURE THAT DIALS WITH THE PEER'S OWN KEY CANNOT SEE A DEFECT ABOUT WHO AUTHORED SOMETHING.**
  *2026-12-10, CONTINUATION §9.3 (SA-PY-166). Enforcement point: RESUME-AUTHOR-1 on the wire with a separate client key,
  in `tests/integration/test_continuation_resume_is_judged_before_it_consumes.py`.*
  Arch ruled py's reading of `original_author` right, and the code was still wrong: the depth brake took the author
  from the current hop, which from the second hop on is the host (§3.6b). The `wire` fixture connects with the peer's
  own key, so "the host" and "who began the chain" were the same identity in every test. **Any row about an author, an
  owner or a principal needs a caller whose key is not the peer's.**
