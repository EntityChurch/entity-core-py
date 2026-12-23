# Running peers, choosing ports, and reading a validator result

**When to open this:** Open this before starting a long-lived peer, and before citing any `validate-complete.sh` number.

Nine instances of one class: a fixed port held by something that is not the peer you think it is — including, twice, **a peer of ours that outlived its own test run**. Plus how to read a multi-pass validator log, and what a green re-run is and is not evidence for.

> These entries were moved verbatim out of `AGENTS.md`. Each is a finding with a
> mechanism and, where one exists, a named enforcement point. An entry that could
> become a check should become one — and then it leaves this file.

---

- ⛔ **"EVERY RED IS X, WHICH WE HAVE NOT BUILT" IS A CLAIM ABOUT X'S ROWS, AND NOBODY HAD READ THEM.**
  *2026-12-15. Enforcement point: none mechanical — before a handoff or packet calls a category's red "just X", open
  the category's rows and read what each asserts.* For two days py's every red was *host/filesystem, not built*, and
  that sentence was true. But the category's rows also asserted things py's `local/files` had never done: the bound
  record a file-bundle entry (FILES Amendment 14, eight days old), a deletion from elsewhere never unlinking, an OS
  refusal never `404`. They became visible only when py served the surface the rows drive. A category the oracle
  cannot drive at us is not a category we pass minus one feature; it measures **nothing** about us.

- ⛔ **THE FROZEN COPY MUST CARRY GO'S `.git`: SINCE `d16562bb` THE GATE REFUSES TO MEASURE WITHOUT IT.**
  *2026-12-14. Enforcement point: the gate itself — it exits `rc=2` in seconds with "cannot read the git tree here …
  refusing to measure".* `tar --exclude=.git` made a copy the script cannot check for a tree that changed under the
  run, so both formats "completed" in seconds. Copy with `(cd ../entity-core-go && tar -cf - .)`; reading go's `.git`
  changes nothing there. **And read what a red is driven through:** at the same oracle the content OC-2…OC-8 rows
  write through `host/filesystem`, so on a peer without it they are scored skips under *HOST-FILESYSTEM* COVERAGE,
  not content defects; `local_files` is gone from the oracle, replaced by `host_filesystem`.

- ⛔ **"N SKIP(S) COUNT AS FAIL" NAMES NO ROW. READ WHICH ROW IS THE SCORED SKIP BEFORE YOU SAY WHOSE RED IT IS.**
  *2026-12-13. Enforcement point: none mechanical; read COVERAGE's* unclassified *list.* Two handoffs and two packets
  reported py's one red as P-10a-1 (`no_body_handler_written_into_tree_501`, go's to fix). That row was in *"+ 2
  not-applicable, outside the figure"*. The scored skip was RESUME-AUTHOR-1, py's own §3.9 gap: an inbound `chain_depth`
  never braked at the dispatch layer (go `-11-c`). Its skip text then read *"a SKIP until it is ruled"*, which made
  a py gap look like a row waiting on arch. Nothing in py's code was read before the red was assigned to go.

- ⛔ **BEFORE ACCEPTING "YOUR HALF-EDITED TREE" FOR A GATE RED, ASK WHICH IMAGE THE PASS RAN: A RETIRED BUILD SWITCH
  LEAVES ITS TAGGED IMAGE IN THE CACHE, AND THE GATE KEEPS SCORING IT.** *2026-12-21. Enforcement point: none here —
  go's gate (routed as P-21b-1 in py `-21-b`).* go's pass 11 starts python with `ENTITY_PY_PERFILE=1`, so
  `peer-manager` wants `entity-core-py-perfile`. py retired `PERFILE` with the 4.0 sweep, `make build PERFILE=1` no
  longer makes that tag, and the image left from `9f296c3` passed the label check and was scored five hours later. go
  read two rows red there as py's mid-edit tree; they were `fef448a`'s fixes, absent from the old image. **Read
  `podman images --format '{{.Repository}}:{{.Tag}} {{.Created}}' | grep entity-core-py` against the pass's log
  before attributing.** And when py retires a build switch, name every consumer of it in the routing packet that
  retires it.

- ⭐ **SCORING REVISION: ANY NATIVE PEER, `validate-peer -category revision_perfile` AND `-category revision`.**
  *2026-12-21; supersedes the 12-18 per-file entry.* Since the 4.0 sweep the per-file merge is every build's, so
  there is no `--revision-perfile`, no `make build PERFILE=1` and no `entity-core-py-perfile` image; go's validator
  accepts and ignores `-perfile`, and runs `revision_perfile` against every target. `uv run entity-core start
  --listen 127.0.0.1:<free> -i <throwaway> --debug --validate --max-lifetime 1500`, then from a frozen go copy
  `go run ./cmd/validate-peer -addr … -identity framework-admin -category <c>`. ⚠ A peer you start to debug keeps
  the code it imported: restoring the source after it starts does not change it, and a fix needs a new peer.

- ⭐ **ONE CATEGORY, AGAINST THE WORKING TREE, IN MINUTES: `validate-peer -category <c>` BESIDE A `peer-manager` TARGET.**
  *2026-12-13.* A full gate is about 40 minutes per format; the revision category is about 2. Start a go reference and
  a py target from the frozen copy (`ENTITY_PYTHON_DIR` = this tree), with the pass-1 target's
  `--debug --validate --signaling-node --publish-root --publish-descriptors --http-poll-addr <free> --serve-closure-root`.
  py refuses an HTTP-poll listener with no serving mode, and refuses closure-root serving with no published root.
  Then run `go run ./cmd/validate-peer -addr … -reference-peer … -category <c>` and `peer-manager stop --suffix`. Not a
  measurement to cite: one category, one format, and a dirty tree builds with no cache. ⚠ **Pass the gate's harness
  flags too, or a row SKIPs that the gate passes**: `network` needs `-keepalive-envelope-ms 6000` (with the target's
  `--keepalive 2000,1000,2`), and without it `network_retry_survives_outage` and `network_reconnect_anchor` skip
  (2026-12-13 b). Read a skip against the last gate log before believing it. ⚠ **Do not run
  `peer-manager prune`.** It edits the registry every session shares; on 2026-12-13 it dropped nine entries belonging to
  other sessions (all dead peers, nothing running, but not ours to touch).

- ⛔ **GO'S `compute-corpus emit --peer` CANNOT DRIVE PY: IT OPENS NO CHANNEL BINDING, AND PY REFUSES A BARE CONNECTION.**
  *2026-12-08, the corpus cross-bless at `39194adb…`. Enforcement point: none; routed to go in the `-08-u` report.*
  The tool never calls `validate.EnableSessionDefaults`, so its first byte fits no binding (ENTITY-CHANNEL-PLAIN §2)
  and py closes, even with `--accept-plain`. Past cross-blesses drove py this way (route B) before every connection
  began with a key exchange; py has no in-tree harness for the in-process profile (route A). **Until go's tool opens a
  binding, a cross-bless "at py" can only be reported as not run.** What can be measured without it: `generate` on
  go's tree reproduces the corpus SHA, and go's own emission answers it.

- ⛔ **TO QUEUE BEHIND ANOTHER SEAT'S GATE, WAIT ON ITS `rc` FILE, NEVER ON `pgrep -f validate-complete`: THE WAIT
  LOOP'S OWN COMMAND LINE MATCHES, SO IT WAITS FOREVER.**
  *2026-12-07, the `-G` pass. Enforcement point: none mechanical; the pattern below.*
  go's gate held the fixed ports, so py's run was queued in one background command:
  `until grep -q "384 rc=" <go>/rc && ! pgrep -f "validate-complete.sh"; do sleep 30; done; …`. go's pair finished
  with `rc=0` inside 25 minutes; ours never started, and the harness killed the command at its two-hour limit. **The
  `pgrep -f` pattern is in the waiting shell's own argv.** Use `ps -eo pid,args | grep "[v]alidate-complete"` (the
  bracket keeps the grep and its parent from matching), or wait on the other seat's `rc` alone. **And run each
  format as its own background command:** one pair can outlast the two-hour limit.

- ⛔ **`~/.cache/scratch/` IS SHARED BY EVERY SEAT ON THIS BOX. FREEZE GO'S TREE INTO `~/.cache/scratch/py/`, OR ITS
  `../` RESOLVES INTO SOMEONE ELSE'S FILES.**
  *2026-12-07, the `-F` measurement. Enforcement point: none mechanical. The candidate is the same make target the
  entry below names, copying into a private directory.*
  The copy was at `~/.cache/scratch/go-frozen`. 23 s into the SHA-256 run, another seat created
  `~/.cache/scratch/entity-core-protocol` and `entity-system-architecture`, symlinks to the **live** sibling trees.
  `validate-complete.sh` tests `[ -d ../entity-core-protocol/specs ]`, so passes 0 and 0b were *"not present"* at
  SHA-256 and ran, against live trees, at SHA-384. Those two are static and measure no peer, so nothing cited moved,
  but the two runs differed in what they ran, and a census that reads the spec could have read a moving one.
  **Check `ls -la ~/.cache/scratch/` for sibling-named entries before a run, and put the copy one level down.**

- ⛔ **THE FROZEN COPY FREEZES GO, NOT PY: `ENTITY_PYTHON_DIR` IS THIS WORKING TREE, AND EVERY PASS
  STARTS A PEER FROM IT.** *2026-12-09, the `3871582d` gate. Enforcement point: none mechanical. The
  candidate is running the gate from a `git worktree` of py at the measured sha.*
  A commit made in this tree while the SHA-384 run was live (`c2f082b`, in-process only) was in the
  peer of every pass started after it, and the scoped tests run beside it loaded the box. The number
  then names no single py tree. That run was not cited; SHA-384 was re-run with the tree still.
  **Edit and test in a separate worktree while a gate runs, or wait.**
- ⚠ **A ROW THAT FAILS ONLY AT SHA-384, IN `0s`, WITH A HARNESS-SIDE MESSAGE, IS THE HARNESS.** *2026-12-09.*
  go's KEYTYPE-AUTHOR-1, -GRANTER-1 and -MULTI-1 at `3871582d` fail at SHA-384 with *"system/peer is
  pinned to the ECFv1-SHA-256 floor … refusing to author it under 0x01"*: go's own entity builder
  refuses to make the row's input, so no request reaches py. go ran that oracle at SHA-256 only. Read
  the FAIL's detail line before reading py's code; route it to go with the line quoted.
- ⛔ **A FROZEN GO COPY ONE LEVEL DOWN RUNS 12 OF 17 PASSES, NOT 14: PASSES 0 AND 0b NEED THE SPEC TREES BESIDE IT.**
  *2026-12-23, the 0.12.0 gate at `b68823f`. Enforcement point: none mechanical; the script prints it in its last
  line (`PASS 0 NOT RUN … · PASS 0b NOT RUN`) and in its "⚠ N of the 17 passes did NOT RUN" count.*
  `validate-complete.sh` reads `../entity-core-protocol/specs` and `../entity-system-architecture/specs` relative to
  the go tree. Under `~/.cache/scratch/py/gate-<sha>/` that is `~/.cache/scratch/py/`, where neither exists, so every
  frozen gate this seat ran (`aee6d604`, `b8589af0`, `3a77f0b0`, the first `173e09fa` run) reported 12 of 17 while go's
  own placement reads 14. Both passes are static, so no py number was wrong, but a "14 of 14 that run" claim beside
  them would have been. **Put `tar` copies of both spec repos at `~/.cache/scratch/py/entity-core-protocol` and
  `…/entity-system-architecture` before the run**, never symlinks to the live trees (the shared-scratch entry
  above). Then read the last line for `PASS 0 exit 0 · PASS 0b exit 0`.
- ⛔ **RUN `validate-complete.sh` FROM A `tar` COPY OF GO'S TREE, NEVER IN `../entity-core-go`. GO MAY BE EDITING THE
  VALIDATOR WHILE YOU MEASURE.**
  *2026-11-25. Enforcement point: none mechanical. The candidate is a make target that copies go's tree into `/tmp` and
  runs the validator there.*
  This session ran it in place while go's seat was adding the P-25c rows and running its own `make test`. The SHA-256
  run stopped after pass 2. SHA-384 stopped at pass 0b with *"2 check(s) newly have no resolved normative home"*: rows
  go had written but not yet registered. That reads like a py failure and is not one. **The run is void**, and it broke
  the read-only rule for sibling trees. The fleet hook forbids `kill`, so a run started in the wrong place cannot be
  stopped by the agent. **Choose the place before you start the run.**
  ⚠ **Copy `.git` too** (`tar -cf - .` in go's tree, extracted under `~/.cache/scratch/`, never `/tmp`, which is RAM
  here). Since `d392a3ec` the script aborts with *"cannot read the git tree here … refusing to measure"* when the copy
  has none, which reads like a failed run and is not one (2026-11-25). Set `ENTITY_PYTHON_DIR` to this repo: the
  copy's `../entity-core-py` does not resolve.

- ⭐⭐ **RUN SHA-384 WHENEVER YOU CITE A NUMBER, AND A FAILURE "BISECTED PRE-EXISTING" IS STILL A DEFECT: A BISECT SAYS
  WHEN, NOT WHY.**
  *2026-11-22, the go `98527c7d` freeze. Enforcement point: none mechanical yet. The candidate is one make target that
  runs `validate-complete.sh python` at both formats against a frozen copy, so a packet's numbers cannot omit one.
  The rows: `tests/integration/test_session_cap_idempotent.py::test_repeat_handshake_reuses_the_cap_under_sha384`,
  `tests/integration/test_v7_69_negotiation.py::test_a_held_handshake_token_is_reused_only_under_the_negotiated_format`,
  `tests/unit/test_http_poll_client_verified.py`.*
  The last SHA-384 run here was 2026-10-12. The first one since found **five** failures. Two were the `peer_issued`
  pair, reported in every SHA-384 line since 10-09 as *"pre-existing, bisected"*. It was a **§1.8 violation**:
  `HttpPollClient._verified` decoded a verified body without its hash, so a SHA-384 home recomputed it. The other
  three were **new** and invisible at SHA-256. Since 0.8.3.26 the format is negotiated *inside*
  `handle_connect_authenticate`, but the peer read `active_hash_format` *before* calling it, so it saw the SHA-256
  default. At the floor that stale value happens to be right. ⚠ **A value read before the function that sets it is
  correct exactly when the default is the answer**, which is what a single-format suite always tests.
  ⚠ **Trace with a spy test, not by reading.** Two readings were wrong before a monkeypatched spy showed
  `held_capability` was never passed, and then that the active format read `0`.

- ⭐⭐ **"A SKIP COUNTS AS A FAILURE" HAS EXACTLY ONE EXCEPTION, THE EXCEPTION EXISTS BECAUSE
  WE FILED FOR IT, AND WE STILL CALLED IT A DEBT.**
  *2026-11-05, `connectivity.handler_not_found_on_unregistered_path`. Enforcement point: the
  check below, and `SA-PY-36`'s own `✅ RULED IN OUR SHAPE` line.*
  Pass 1, 6 and 7 of `validate-complete.sh python` each report one scored skip, and the round's
  first write-up said *"not excused — a skip counts as a failure in this repo's rules, and that
  row is owed work in a later round."* **It is `SA-PY-36`, our own filing, ruled in our shape
  on 2026-09-04.** `0.8.2.8` added §3.3's total-handler exception because of it: at a peer
  registering a catch-all pattern *"no unregistered path exists, so the row's input is
  unconstructible … Such a peer is conformant; the check MUST record a **declared** SKIP."*
  go's `classifyHandlerNotFound` tags it `totalHandlerSkipMarker` and `isTotalHandlerSkip`
  exempts it — which is why the pass exits 0 with a skip in it, and why the exit code and the
  skip count disagree on purpose.
  ⭐ **The check, before calling any skip a debt: grep `docs/SPEC-AMBIGUITIES.md` for the row
  name.** A *declared* skip and an unexamined one look identical in a summary line; the
  difference is a ruling, and ours are in our own file.
  ⚠ **The default is still right and should stay harsh** — a skip counts as a failure. This is
  the one category it does not cover, and getting it wrong in the flattering direction (calling
  a conformant posture a debt) is cheap, while getting it wrong the other way is how an
  allowlist starts.

- ⭐⭐ **WRITING DOWN *"COULD NOT MEASURE, AND WHY"* IS WHAT MAKES IT OBVIOUS TO COME BACK —
  AND IT TOOK ONE SECTION, NOT A ROUND.**
  *2026-11-05, DRAFT 18's cut. Enforcement point: the habit, plus the pre-flight below.*
  Another seat's `validate-complete.sh rust` was live on this box while this round's work
  landed. Running ours across it would have produced numbers that read as one measurement —
  the tenth instance of that class in this file. So the packet was drafted with a section
  titled *"What this packet does NOT claim"*, naming the concurrent run and carrying
  `make test` instead. Then the rust run exited, the box went quiet, the gate ran clean, and
  **that section became §9 Measured.**
  ⭐ **The rule: when the box is busy, draft the packet with the absence NAMED rather than
  waiting to send or sending a weak number.** All three options cost the same minute; only
  this one leaves something a later hour can convert. A packet held for a measurement is a
  packet nobody receives, and a weak number is worse than none because it reads as evidence.
  ⚠ **Check for the other seat's process, not just the ports.** `ps aux | grep
  validate-complete` and `podman ps` for an `entity-pm-*` container — the rust run held no
  port of ours and a port probe would have called the box clean.

- ⭐⭐ **THE VALIDATOR DETECTS A MOVING ORACLE TREE AND SAYS THE RUN IS NOT A MEASUREMENT — SO
  RUN AGAINST A FROZEN COPY, AND TAKE IT WITH `tar` BECAUSE THIS REPO DOES NOT RUN GIT IN A
  SIBLING TREE.**
  *2026-11-05. Enforcement point: copy the oracle tree before the run; cite the copy's state
  and the source tip in the packet.*
  `validate-complete.sh` now ends with *"⛔ The Go tree changed while this gate ran (tree
  `<a>` at start, `<b>` at end). A later pass may have built a different entity-peer. This run
  is not a measurement of either tree: re-run it with the tree left alone."* It fired on a run
  of ours because go's seat was committing its new fixture while the run was in flight —
  **the hazard this file recorded one round earlier, now detected by the script rather than by
  us.**
  ⭐ **The remedy is a frozen copy**, and the method matters here: rust's seat uses
  `git archive <sha> | tar -x` into `/tmp`, which their rules allow. **Ours forbid any git
  operation in a sibling tree**, so take the working tree with
  `tar -C <sibling> --exclude=.git -cf - . | tar -C /tmp/<dir> -xf -`, then `git init` + one
  commit **in the copy**. The gate needs `ENTITY_PYTHON_DIR` set when it runs outside the
  sibling layout.
  ⚠ **Say which you measured.** *"At go `dev` @ `<sha>`"* and *"at a frozen copy of go's
  working tree taken at `<sha>`"* are different claims, and only the second is reproducible
  when the other seat is mid-round.
  ⚠ **Name the copy from the copy, after the `tar`** (`git -C <copy> log -1`). *2026-12-17 (b):* go read `76c998b1`
  before the copy and was `aee6d604` in it: its seat committed a handoff in between. The directory and the gate
  script were first named for the tip read beforehand.
  ⛔ **And a frozen copy does not protect you from the box.** The run that used one still died:
  another seat's gate was building images in the same podman storage, and the host's btrfs
  metadata was exhausted. See `BUILD-TOOLCHAIN-AND-ENVIRONMENT.md`.

- ⭐⭐ **A GATE RUN ACROSS A MOVING TREE PRODUCES NUMBERS THAT READ AS ONE MEASUREMENT, AND THE
  LOG SAYS SO IN A LINE NOBODY LOOKS AT.**
  *2026-11-04, DRAFT 15/16 round, and it is self-inflicted rather than the box's. Enforcement
  point: `git status --short` before launching, and read the log's
  `peer-manager: … (already built from <sha>)` lines **per pass** before citing anything.*
  `validate-complete.sh` was launched in the background and the session kept working —
  commits, then an uncommitted fix. **peer-manager builds the py image from the working tree**,
  so a clean tree at HEAD reuses `entity-core-py:src-<sha>` and a dirty one forces
  `--no-cache`: the run's twelve passes therefore measured **three different commits plus a
  dirty tree**, and the summary at the end looks exactly like one run of one build.
  ⛔ The tell was there and was read only afterwards: pass 7's log line said *"already built
  from 68a491e6ff7f"* while passes 1 and 6 had been built from something else.
  ⚠ **This is the opposite failure from the nine instances above.** Those are *something else
  held the port / was running*; this is *we moved the thing being measured*. The pre-flight
  was clean and no other gate ran on the box for any of the three runs. **A clean pre-flight
  does not make a run a measurement.**
  ⭐ The rule: **a cited gate number names a commit, and the tree was clean for the whole
  run.** If a fix cannot wait, kill the run rather than letting it finish — a finished run of
  mixed code costs more than a re-run, because it reads as evidence.

- ⭐⭐ **THE PRE-FLIGHT IS NOT A ONE-TIME CHECK: ANOTHER SEAT'S GATE CAN START *AFTER* YOURS,
  AND A CONCURRENT GATE REDDENS A WHOLE CATEGORY IN ONE 40 ms BURST THAT READS EXACTLY LIKE A
  PEER DEFECT.**
  *2026-11-02, tenth instance of this class and a new shape. Enforcement point: re-run
  `ps aux | grep "[v]alidate-complete"` **when a result surprises you**, not only before
  starting — and record in any cited number whether the box was contended.*
  A clean pre-flight at the start, then **67 of pass 1b's 79 `session_layer` rows failed** with
  `session: handshake failed: no flight 2: EOF`, in a category that took **40 ms for 79 rows**
  where pass 1 took 9 s for 80 — and **the same rows passed in pass 1, against the same peer
  process.** That pattern has an obvious wrong reading (*the peer stops accepting part-way
  through*) and this implementation went a long way down it: fd ceiling (`ulimit -n` is 524288 — no),
  §4.10 (e)'s unauthenticated-session bound, then §4.10 (h)'s per-source handshake rate, which
  at 79 handshakes in 40 ms would be ~1975/s against a 128/s bound and **fits the symptom
  perfectly.**
  ⛔ **It was none of them. Two `validate-complete.sh rust` runs from another seat were
  active on this box at the same timestamp**, found by one `ps` prompted by noticing
  `/tmp/vc-rust.log` carrying the same minute as my own log. The discriminator was sitting in
  a directory listing.
  ⭐ **And this closes an open cross-impl observation rather than opening one.** go had
  reported *"py pass 1b showed 69 session_layer failures with connection reset; re-run three
  times in isolation it was 79/79 each time — reported as seen once and not reproduced."*
  **In isolation is the whole answer.** A concurrent gate is not visible in either seat's log,
  so from go's side the only honest report was *not reproduced*, and from ours the only honest
  report is *reproduced under contention, cause external*.
  ⚠ **The §4.10 (h) hypothesis was not confirmed and must not be carried as if it were** — no
  `[rate]` line appears in any peer log for the run. It is written down here because it fits
  the numbers and will fit them again: the next reader who sees this burst should check for a
  concurrent gate *before* re-tuning a DoS bound. The bound's own comment already records
  being raised an order of magnitude once for this exact misdiagnosis.
  ⭐⭐ **The fleet's kill ban was load-bearing here, and this is the first time it has been.**
  Six processes looked like leftovers of mine and `kill` was denied by policy
  (its reason: a kill on a shared machine is not local to the session that issues it). One of the six — pid 3432593 — was **the other
  seat's running rust gate.** Killing it would have destroyed another seat's measurement and
  left this one still failing, with no way to connect the two. The policy's stated reason is
  exactly the thing that happened.

- ⭐⭐ **READ WHAT THE PRE-FLIGHT MATCHES *ARE*, NOT HOW MANY THERE ARE — A COUNT ALONE DEFERS
  FOR NOTHING.**
  *2026-10-12. Enforcement point: the pre-flight is `ps aux | grep "[v]alidate-complete"` and
  then **read the lines**, never `grep -c`.*
  `ps aux | grep -c "[v]alidate-complete"` returned **2**, which reads exactly like *"another
  seat is running the gate, defer"* — the eighth-instance shape this file exists for. Both
  matches were **bash wrappers** whose command line merely contained the string, not the
  script. The three peers actually running were stale go peers on `19801`/`19805`/`19811` from
  August and October, holding nothing the harness wants. A count would have cost a deferred
  measurement; reading the lines cost one command.

- ⭐⭐ **`make build` BEFORE EVERY RUN, AND EXPECT TO RUN THE GATE FIVE OR SIX TIMES — EACH
  RE-RUN UNCOVERS THE NEXT LAYER OF THE SAME DEFECT.**
  *2026-10-12, revisions 11-14. Six runs: `4 F` → `2 F` → `2 F` → `1 F` → `1 F` → `0 F`.*
  The py peer runs as a podman container from `entity-core-py:latest`, so a validator run after
  an edit measures the **last build**. Six runs, six rebuilds.
  ⚠ **The part worth planning for: three of those six looked like "nearly done" and were a
  different defect each time.** S-15 rule 3 alone went chain-not-persisted → links-not-
  persisted → wrong-shape-walk → wrong-code, and each fix was necessary and insufficient. **A
  falling failure count is not progress toward one root cause**, and budgeting one re-run is
  how a round ends with a packet claiming green it does not have.

- ⭐⭐ **`make build` BEFORE A `validate-complete.sh` RUN IS REDUNDANT, AND BELIEVING IT IS THE
  SAFEGUARD IS WHAT MAKES A BISECT MEASURE THE WRONG CODE.**
  *2026-10-09. Enforcement point: none needed here — the control is **go's**, in
  `cmd/peer-manager/podman.go::ensureImage`. What is owed is that we stop citing a precaution
  that is not the one doing the work.*
  Our own status prose said *"every run was preceded by `make build`, because the py peer runs
  as a podman container and a validator run after an edit otherwise measures the last build."*
  The second half is **false for the validator path**. `peer-manager` builds the image itself,
  from `../entity-core-py` (or `ENTITY_PYTHON_DIR`), and go built the staleness control
  deliberately: a **clean** tree at HEAD `C` reuses `entity-core-py:src-C` and skips the build;
  **a dirty tree or a moved HEAD forces `--no-cache`.** So an edited tree is always rebuilt, and
  `make build` first changes nothing.
  ⛔ **The cost of believing otherwise was a bisect that silently measured the wrong commit.**
  To get a pre-revision-9 SHA-384 baseline we added a worktree at the old tip and ran `make
  build` **in it** — and then ran the validator, which rebuilt from `../entity-core-py` and
  measured the **new** code. The result looked plausible: `1753 · 2 F`, byte-identical to the
  tip's, which reads as *"these two failures are pre-existing"* — the exact conclusion the
  bisect was run to establish. **A control that produces the expected answer for the wrong
  reason is worse than no control.** What exposed it was one grep: the baseline log **passed**
  `security.handshake_token_carries_expires_at`, a row the old code cannot pass.
  ⭐ **The lesson is the discriminator, not the flag.** `ENTITY_PYTHON_DIR=/tmp/py-bisect` is
  the fix, and the rule is: **before citing a baseline, assert that the baseline FAILS something
  the new code passes.** A bisect whose two arms agree everywhere has not been shown to have two
  arms.
  ⚠ The `make build` sentence is still right for a peer **we** start from the image — `make
  test`, an interop peer, a manual `podman run`. It is wrong only where peer-manager owns the
  build, which is every `validate-complete.sh` run.


- ⭐⭐ **A LIVENESS PROBE ONE LEVEL WEAKER THAN ITS SUITE'S ASSERTION REPORTS THE DIFFERENCE AS
  A DEFECT. A PARITY SUITE PROBES THE SURFACE IT IS ABOUT TO COMPARE.**
  *2026-10-07, fourth instance of the fixed-port class and a **new shape**. Enforcement point:
  `tests/interop/peer_liveness.py::peer_serves_core_types`, used by
  `tests/interop/test_type_parity.py`.*
  `entity-avalonia` — a **browser-tier entity peer** from a sibling repo — held 9000. It
  completes the handshake and reports a `peer_id`, so `peer_available` was right and the suite
  **did not skip**; it then compared type definitions against a peer that serves none and
  reported *"Remote missing type"* for all 23 core types. **Two red rows in a clean tree,
  reading exactly like a cohort type-census divergence.**
  The previous three instances were *foreign* processes (a Selenium container, an unrelated
  publisher) and the lesson drawn was *"probe for a peer, not a socket."* That lesson was
  **correctly applied and still insufficient**: a handshake proves *an entity peer*, and a
  parity suite needs *a peer that serves the surface it is about to compare*. Every peer in
  this ecosystem that is not a core reference peer sits in that gap.
  The generic probe is right for suites that need *a* peer, so the fix is a **second, narrower
  predicate** rather than a tightening — and the rule: **a suite's skip guard asserts at least
  as much as the suite's weakest assertion.**

- ⭐ **A BACKGROUNDED TEST RUN THAT OUTLIVES ITS TIMEOUT KEEPS ITS PEERS BOUND AND POISONS
  EVERY LATER RUN, NON-DETERMINISTICALLY.**
  *2026-10-07. No enforcement point here — this is an operating note, and the remedy needs the
  operator.*
  Two `pytest` runs launched in the background exceeded their timeouts and kept running for
  **thirty minutes**, holding fixed test ports. The symptom is not a stable failure: the
  surviving run **cycles through ports as it goes**, so each later full-suite run failed a
  *different* handful of tests with `OSError: [Errno 98] address already in use`, and every one
  of them passed in isolation. That reads as flakiness in the code under test.
  **Two rules.** Before trusting a full-suite result, `ss -ltnp | grep 19[0-9][0-9][0-9]` and
  check whether anything is bound; a failure set that changes between identical runs is the
  signature. And **this box forbids `kill` to agent seats by hook** (fleet policy — a kill here
  is not local to the session that issues it), so the remedy is to **ask the operator** with the PIDs, not to
  work around it. Prefer a foreground run with a generous timeout over a background one you
  cannot reap.


- ⛔ **EIGHTH INSTANCE, AND IT WAS NOT A LEFTOVER — IT WAS A CONCURRENT RUN BY ANOTHER SESSION.**
  *2026-10-02.* `validate-complete.sh python` could not be run for the `0.8.3.23` report at all:
  `ps aux | grep validate-complete` showed a **live `validate-complete.sh rust`** (`pid
  3195421`, started 17:03, container `entity-pm-vc-c3195421`) and `9451` was held by its peer
  (`pid 3211282`). The harness binds **fixed** HTTP-poll ports, so two runs collide — ours would
  have corrupted their measurement and produced a meaningless one of our own.
  **The pre-flight check is already written down in this file** (*"before running the validator,
  check `ps aux | grep validate-complete` — the fixed ports mean a concurrent run by another
  session collides"*) and running it is what turned a mystifying mid-run failure into a
  scheduling fact. ⭐ **This is the entry doing its job**, which is worth recording as a win:
  the cost was a deferred number, not an afternoon.
  **What to do when it happens:** do **not** wait silently and do **not** report the local suite
  as though it were the gate. State the debt in the packet (`ROUTING-2026-10-02-a` §2 does), say
  which claims are therefore source-read only, and run it when the host is free.
  ⚠ **And route the structural half:** the harness's fixed ports make the validator
  **un-runnable concurrently by two seats on one host**, and the collision presents as a peer
  defect rather than as contention. That is a cohort-level property of the harness, not of
  anyone's peer.

- **THE FIFTH INSTANCE IS STILL LIVE AND NOW HAS A COST — budget for two interop failures on
  every full run.** *2026-10-02, re-confirmed.*
  `tests/interop/test_type_parity.py` fails 2 rows against `127.0.0.1:9000`, held by
  `entity-avalonia` (`pid 1523617`) — a real entity peer from the `entity-browser-rust` family
  that answers the handshake and serves none of the core types. Verified pre-existing by
  stashing the work and re-running: **identical failures on the clean tree.**
  Recorded here already as deliberately-not-fixed (the obvious repair converts the regression
  the test exists to catch into a skip). ⭐ **What this pass adds: do the stash-and-rerun before
  attributing ANY interop failure to your diff**, and quote the result. It is two commands and
  it is the difference between *"2 pre-existing, verified"* and a paragraph of speculation in a
  report that another seat will act on.

- **SEVENTH instance of the fixed-port class, and the port was chosen BY the documented rule —
  because the documented set is the VALIDATOR's, and this repo binds its own.** *2026-09-16.*
  The standing rule says: pick a debugging port **below 32 768** (outside the ephemeral range)
  and **outside the harness's fixed set (`9000`, `9401`, `9451`, `9452`)**. Followed exactly:
  `19501`. Ten errors on the next full run, every one `[Errno 98] address already in use` at
  `127.0.0.1:19501` — because **`tests/integration/test_durability_contract.py` and
  `test_subscription_burst_real_wire.py` bind `19501` as a fixed port** (the first was deleted
  with EXTENSION-DURABILITY on 2026-11-19; the second still binds it).
  **The enumerated set was never the whole set.** It was assembled from the *cohort validator's*
  ports, by sessions tripping over *the validator's* leftovers — so it names the ports another
  repo's harness owns and is silent about the ones ours does. A rule stated as a list is only as
  wide as the incidents that built it, and every incident here came from one direction.
  **The rule, restated so it is closed:** before binding a long-lived debugging peer,
  `grep -rn "<port>" tests/` **in this repo** as well as checking the documented set — or take
  the port from `ss -ltnp` *plus* a grep, never from the list alone. The cheap general form:
  **debug on a port the repo never mentions**, e.g. `18xxx`, and grep to confirm.
  ⭐ **And the self-reaping worked, which is the half worth recording as a win.** The peer was
  started with `ENTITY_PEER_MAX_LIFETIME=900` and reaped itself on schedule, on a box where an
  agent cannot `kill` — the fifth-instance remedy (*a process an agent cannot reap must reap
  itself*) doing exactly its job. The cost of this instance was one re-run, not a leftover that
  outlives the session. **Set the lifetime even when you are sure the port is free**; it is what
  turned a permanent collision into a ten-minute one.

- **Fifth instance of the fixed-port class, and the probe is no longer the defect — the
  ASSUMPTION about which peer is.** *2026-09-11.* `tests/interop/test_type_parity.py` failed
  against `127.0.0.1:9000` with *"Remote peer missing types: [all 37]"*. The 2026-08-22 fix made
  `peer_liveness.peer_available` complete a **handshake** rather than test for a socket, and it
  worked: the process holding 9000 (`entity-avalonia`, an unrelated app from the
  `entity-browser-rust` family on this host) **is** an entity peer and answers the handshake.
  So the probe is right and the test's premise is what is wrong — it assumes the peer at 9000
  is *the reference peer*, and no handshake can establish that.
  **Deliberately not "fixed":** the obvious repair — skip when the peer serves none of the core
  types — converts the exact regression this test exists to catch into a skip. What the class
  actually needs is an identity assertion (a pinned peer_id or a served marker), which is design
  work rather than a guard. Recorded so the next session does not re-diagnose it: `ss -ltnp |
  grep 9000` first, and if something answers, ask **which** peer before reading the failure.

- **A validator failure on a fixed port is a leftover peer until proven otherwise.**
  *2026-08-17.* `validate-complete.sh` binds **fixed** HTTP-poll ports (9451/9452), so a
  run that aborts leaves a peer holding them — one survived **seventeen minutes** into
  later runs here. It then presents as a peer defect wearing four different costumes: a
  refused dial (`tcp_connect`), a scoped peer that never comes up, and — the convincing
  one — a **content-fetch 404 under a stable root**, which reads exactly like the
  serving gap the vector's own message argues for, because the *stale* peer genuinely does
  not have the node. That message ("a node that will not fetch under a stable root is a
  serving gap, not a harness race") is right about its own peer and says nothing about
  *which* peer answered. **Before theorising, run `ss -ltnp | grep 945` and
  `podman ps | grep entity-pm`** — the question is not "is the root stable?" but "is this
  the peer I started?". Cost of skipping it here: a confidently-written handoff section
  diagnosing a race that did not exist.
  **Second instance, 2026-08-18, and the leftover was *our own previous run*.** A
  `validate-complete.sh` that exits non-zero mid-suite does **not** reap its peer container,
  so the next run's pass 2 dies on `[Errno 98] address already in use` at 9452 — and it
  presents as *"the namespace-scoped peer never comes up,"* which reads like the scoped
  configuration being broken rather than like a port. **So the discipline has a second half:
  after any validator run that did not exit 0, `podman stop entity-pm-*` before re-measuring.**
  The first run failed for a real reason (a genuine FAIL we then fixed); the failure it left
  behind was not related to that reason at all, which is exactly why the two get conflated.
  **Third instance, 2026-08-19, and the port was held by something that is not a peer at all.**
  `tests/interop/` dials a fixed `127.0.0.1:9000` and its `rust_peer_available` fixture skips on
  *"nothing is listening"* — so when an unrelated container publishes 9000 (here a Selenium
  `e2e-firefox` / `perf-chrome` from another project on the same host), the probe sees a
  listener, the suite does **not** skip, and `test_connect_to_rust_peer` dies mid-handshake with
  an `IncompleteReadError` that reads exactly like a protocol regression in whatever you just
  changed. **A liveness probe that tests for a socket rather than for a peer converts a foreign
  process into a false failure in your own diff.** Same first move as the other two: `ss -ltnp |
  grep 9000` before theorising, and check `podman ps` for a publisher — a container from an
  unrelated project counts. (Also: before running the validator, check `ps aux | grep
  validate-complete` — the fixed ports mean a **concurrent** run by another session collides
  with yours, and neither result is citable.)
  **And that pre-flight is a point-in-time sample, which is the half it does not say.**
  *2026-09-01:* the check was clean, and a `validate-complete.sh rust` from another session
  started **after** it and ran alongside. **The collision does not announce itself** — there is
  no port error and no message naming another run. The tell is the *count*: pass 1 reported
  `PARTIAL — 4 total ran` against an expected ~1616, i.e. the peer never came up and the run
  reported a shape, not a failure. **So the rule is: read pass 1's total before reading its
  verdict, and re-check `ps aux` when it is anomalous** — a two-order-of-magnitude shortfall is
  a harness fact, never a conformance result, and it is the one number that separates
  "collided" from "failed" without any log-reading at all.
  **Fourth instance, 2026-08-22, and the leftover was a peer *this session* started and could not
  stop.** `validate-complete.sh python` came back `1591 P · 6 F`, all six `peer_issued`, all six
  saying `bind: address already in use` on `127.0.0.1:9401` — which is where `-peer-issued-addr`
  binds its fixture registry by default, and where a debugging peer started an hour earlier was
  still listening. **The new part is the remedy, because the usual one is unavailable:** this box
  blocks agents from killing processes by policy, so *"stop the leftover"* is not a move an agent
  has. `validate-complete.sh` takes `PI_PORT` from the environment, so the run was **re-measured**
  at `PI_PORT=9411` (→ `0 F`) rather than attributed to the collision from the log message. That
  ordering is the discipline and it is the *"it's the environment" is the flattering hypothesis*
  rule applied to the case where the flattering hypothesis is **true**: the error string named the
  cause outright and it was *still* cheaper to re-measure than to publish an attribution. **Two
  standing consequences:** before starting any long-lived peer for debugging, pick a port outside
  the harness's fixed set (`9000`, `9401`, `9451`, `9452`), because you may not be able to take it
  back; and when a fixed-port collision is unavoidable, look for the **environment override in the
  harness** before you look for a process to end.
  **Fifth instance, 2026-08-22, from the *creating* side — and the four entries above are all
  written by the seat that tripped over a leftover, which is why none of them fixed it.**
  ***RATIFIED*** — the shapes are now five deep and the remedy was never "be more careful".
  Every entry above ends in a *detection* rule (`ss -ltnp` first, re-measure on a free port,
  check `podman ps`). None asks why a peer outlives the session that started it, because from
  the tripping side the leftover is someone else's artifact. Measured here: `cmd_start` ended in
  a bare `await peer.serve_forever()` and installed **no signal handlers at all**, so
  - a peer started by hand ran until something signalled it, and **an agent on this host cannot
    signal anything** — `kill` was withdrawn precisely because agents leaned on it. A workflow
    whose only teardown is a tool you do not have is a workflow with no teardown.
  - `ENTRYPOINT ["entity-core"]` makes the peer **PID 1**, where the kernel does *not* apply a
    signal's default disposition: a SIGTERM with **no installed handler is discarded, not
    fatal**. So `podman stop` paid its full timeout and SIGKILLed — every time, for months —
    and the lesson everyone drew was *"reaping a peer means escalating to a kill."* The two
    leftover `entity-pm-*` containers reaped this session both logged it verbatim.
  - the `except KeyboardInterrupt` arm that *looked* like the shutdown path **never ran**.
    KeyboardInterrupt is raised into the event loop, not into the coroutine's `try`, so it
    propagated past the handler; measured pre-fix exit status was `-2` (killed by SIGINT), not
    `0`. **A shutdown path that has only ever been exercised by Ctrl+C in a terminal has never
    been exercised at all** — nothing in 4000 tests asserted an exit *status*, only that the
    process was gone, and SIGKILL satisfies that too.
  **The rule: a process an agent cannot reap must reap itself.** Where a lifetime cannot be
  bounded by the thing that created it, bound it at the process — `--max-lifetime`, defaulted
  from `$ENTITY_PEER_MAX_LIFETIME`, because a *flag* binds only the peers whose author
  remembered it, which is exactly the set that was never the problem. A malformed value is a
  hard refusal: a typo'd bound is a request for a bound, and demoting it to "unbounded" hands
  back the leak at the one moment nobody is looking.
  **And the test has to assert the property, not the symptom** — *the port comes back*, and a
  **clean** exit status. A peer that dies without running `stop()` also exits and also frees its
  port; a liveness-only row scores the broken peer green, which is how this survived five
  entries' worth of attention. Enforcement point:
  `tests/integration/test_peer_max_lifetime.py` — the flag, the env default, the explicit-zero
  override, SIGTERM, SIGINT, and the malformed-env refusals, each mutation-verified RED on
  exactly the predicted rows (four mutations: race unarmed, env fail-open, env unwired, handlers
  uninstalled). The teeth control holds an *unbounded* peer up across the same window, so the
  headline row's exit is attributable to the flag rather than to a peer falling over on boot.
  **Sixth instance, 2026-09-12, and the collision was created BY MY OWN RUN, AFTER the
  pre-flight, on a port the pre-flight correctly reported free.** Every instance above is
  *somebody else's leftover* — the remedy each time was detection (`ss -ltnp` first, re-measure
  on a free port, check `podman ps`). This one is not a leftover at all, and no detection step
  could have found it.
  `validate-complete.sh python` was run on *"free"* ports `POLL_PORT=39451 PI_PORT=39401`. The
  pre-flight was clean, the script's **own** probe of `POLL_PORT` and `POLL_PORT+1` passed, and
  passes 0 / 0b / 1 / 1b all completed — `1644 total, 1627 P, 16 W, 0 F, 1 S`. **Pass 2 then
  died bringing up the namespace-scoped peer:** `OSError: [Errno 98] … bind on address
  ('127.0.0.1', 39452)`, which is `NS_PORT = POLL_PORT + 1`.
  **`cat /proc/sys/net/ipv4/ip_local_port_range` → `32768 60999`.** 39452 is **inside the
  ephemeral range**. Passes 1 and 1b drive `concurrency.t2_1_sustained_load` — C workers ×
  10 000 requests — so the run's own outbound connections are being handed source ports out of
  that range, and one of them took 39452 in the window between the probe and pass 2's bind.
  Nothing was listening on it before the run and nothing was after it; measured both times.
  **Why it presents as something else, which is the whole reason it is worth an entry.** The
  failure lands on the *namespace-scoped* peer — the one configuration that differs from every
  other pass — one pass after an authorization-path change, in a session whose whole subject was
  authorization. The peer log's **last line** is the bind error, but the forty lines above it are
  a healthy boot (every extension initialized, `Listening on 127.0.0.1:41763`), so a `tail -5`
  shows a peer that came up and then died, which reads as *"the scoped configuration is broken by
  your diff."* It is the *"is this the peer I started?"* discipline with the question moved:
  **the peer is right and the port is wrong, and the port was stolen by the harness itself.**
  **The rule, and it is a one-line change to how ports are chosen:** pick harness ports **below
  32 768** — outside the ephemeral range *and* outside the harness's fixed set
  (`9000`, `9401`, `9451`, `9452`). A port in the ephemeral range is not *free*, it is
  *unclaimed*, and under a load-driving suite those are different things. Re-measured at
  `POLL_PORT=19451 PI_PORT=19401`. *(The other session's concurrent run this session pre-flighted
  around used `41953`/`41954`/`51919` — all three inside the range, so the same trap is live for
  whoever reads its result.)*
  **And the standing ordering held and is worth restating:** pass 1's **total** was read before
  its verdict. `1644 total` is the full check set, not a shortfall, so the `0 F` is a real
  conformance result and pass 2's death is a separate, later, harness fact. Had the rule been
  skipped, *"the validator failed"* was the available summary — and it would have been wrong
  about the only number anyone cites.

- **"It's the environment" is the flattering hypothesis for a flaky gate, and it needs the same
  evidence as any other.** *Candidate, 2026-08-20 — and I published the under-evidenced version
  first, which is why it is here.* `concurrency.t2_1_sustained_load` (go's oracle: C workers ×
  **10 000 `tree.get`s**, p50 of the last window vs the first, ceiling **4.0x**) FAILed a run, so I
  re-ran on a quiet host, it PASSed, and I reported *"host load, not this diff."* **One confirming
  re-run is not evidence for an attribution** — it is evidence that the check is not deterministic,
  which is a different claim. Three runs later the numbers are: `36.7s → PASS` · `44.0s → FAIL 4.1x`
  (first-window 39.05 ms, last 161.02 ms) · `56.6s → FAIL 4.2x` (39.11 ms, 164.22 ms). **The failing
  windows are near-identical**, the verdict tracks the wall time of the 10k run, and *pass 1b passes
  every time on the same tree.* So the honest statement is *"py sits at 4.0–4.2x against a 4.0x
  ceiling and crosses it about half the time,"* and **whether the slowness is host-side or peer-side
  is not established** — it could equally be a real sustained-load degradation worth fixing or a
  ceiling too tight for a peer at py's throughput.
  **Same law as *"they read the spec differently" is the flattering hypothesis***, one floor down,
  with a flaky gate as the subject instead of a sibling's code. The environment is the hypothesis
  that costs you nothing and closes the question, which is exactly why it needs the higher bar.
  **The check:** for a gate that flips, **record the measured numbers across runs, never the
  verdict** — a verdict re-run until green reads identical to one that was green, and the numbers
  are what tell the two apart. The half that *is* established gets stated separately and stays
  stated: t2_1 drives `tree.get` on a hot path, so a diff on the registry config path is provably
  not on it. **"Not my diff" and "not the peer" are two claims; the evidence for the first says
  nothing about the second.**

- **The validator measures your *working tree*, so don't edit it mid-run — and pin the
  oracle or the number is not citable.** *2026-08-18, both halves learned in one run.*
  `peer-manager` rebuilds the peer image from the working tree per pass (it logs
  `working tree dirty at <sha>`), so a run started before an edit and finishing after it
  reports passes measured against **two different trees** under one summary. Run 8 here
  straddled a `peer.py` change exactly that way and had to be thrown out and re-run from a
  committed tree. **Commit first, then measure.**
  Second half: `AGENTS-STANDARD` wants `N·0F @ <oracle-commit>`, and our own handoffs
  published `1594 · 0 F` with no go commit. The cost was concrete — when core-go's validator
  gained `subscriptions.events_vocabulary_filter` (`41ecf0b`) it was impossible to tell from
  our records whether the previous run had included it, so the only way to know was to run
  again. **A conformance number without its oracle commit is a number you will have to
  re-measure.**

- **Read pass 1 before you read the verdict — and a PASS read from the wrong pass is the same
  error wearing the opposite costume.** *Candidate, 2026-09-03.* The standing rule says a
  two-order-of-magnitude shortfall in pass 1's **total** is a harness fact, so read the count
  before the verdict. This is its mirror: `validate-complete.sh` runs seven passes against
  differently-built peers, `tail`ing the log showed
  `PASS connectivity.handler_not_found_on_unregistered_path`, and **pass 1 is a FAIL** — the
  passing line belonged to a later pass with a different peer configuration. I nearly published
  *"the cohort's 404 check passes against us"* on it, against a source read that said it could
  not. **`grep -n` the check name and look at the line numbers, never `tail`** — a multi-pass
  log has one line per pass per check and no two of them are claims about the same peer.
  *And the reasoning was right: the measurement that "disagreed" with it was never a
  measurement of the same thing.*

- ⛔ **SUPERSEDED, AND IT WAS WRONG IN THE DIRECTION THAT COSTS MOST: PASS 7's `odr3` WAS OURS
  ALL ALONG, AND THIS ENTRY TOLD THE NEXT SESSION NOT TO LOOK.**
  *Rewritten 2026-10-19. Enforcement point:
  `tests/unit/test_s10_verify_before_bind.py::test_a_strangers_signature_is_refused_at_another_peers_slot`.*
  What this entry said (2026-10-15): `peer-manager start` resolved `--inbox-relay-registry <name>`
  to a peer-id field holding the literal string `(connect to discover)` for every python and rust
  peer, so `odr2` failed for a harness reason — **true, and measured** — and therefore *"`odr3`
  fails behind the same cause and reports something else, so it cannot be attributed while
  `odr2`'s cause stands. Do not take a PASS 7 `odr*` red as a py defect without reading B's
  command line first."*
  **The inference was wrong.** `odr3`'s message was not a symptom of `odr2`'s cause; it was a
  precise report of a different defect — *"the peer BOUND a stranger's signature at the
  destination's slot: a signature binds only at its signer's slot (S-10)"* — and it was ours.
  Measured 2026-10-19: `odr2` **passes** (the harness cause is gone) and `odr3` failed on its own
  stated ground until we fixed the answer `tree:put` gives a signature filed at another peer's
  slot.
  ⭐ **The lesson is about the shape of the inference, not about `odr*`.** *"A neighbouring row
  fails for a harness reason"* is evidence about the neighbour. **Two rows in one category share
  a fixture, not a cause** — and `odr3`'s failure text named its own rule, which is exactly the
  artifact that should have outranked the adjacency argument. ⚠ **A deferral written into memory
  is read as a ruling**: this entry's last line was an instruction to the next session, and it
  held a real security-adjacent defect out of scope for four days.
  **What to keep:** `peer-manager list` is still worth reading before attributing a multi-peer
  red (the `(connect to discover)` field was real), and B's command line is still cheap to check.
  **What to drop:** using it to explain a row that reports something else.

- **BISECT A NEW PASS BEFORE REPORTING IT, and the cheap way is `ENTITY_PYTHON_DIR`.**
  *Candidate, 2026-10-15.* PASS 7's first run against py showed 7 failures and the
  temptation was to call them pre-existing on their subject matter (route tables, relay
  hops). `git worktree add /tmp/py-pre <pre-change-sha>` + `make build` there +
  `ENTITY_PYTHON_DIR=/tmp/py-pre go run ./cmd/peer-manager start --type python …` measures
  the old tree in fifteen minutes. **The result was better than "pre-existing": 9 failures
  before, 7 after — the round under test had CLOSED two** (`acme_14_1_*`, the delegated-
  controller rows §4.2a caused), which is a claim worth making and one nobody would have made
  from the failure list alone. ⚠ The image tag is fixed (`entity-core-py:latest`), so the
  worktree build **clobbers** it: `make build` from the real tree again before any further
  measurement, and `peer-manager`'s *"image is current (already built from <sha>)"* line is
  how you confirm which tree you just measured.

- **A failed gate run leaves peers that NO instrument on this box can reap, and the ports
  stay held.** *Candidate, 2026-10-15.* `validate-complete.sh` exiting non-zero skips its
  cleanup; `peer-manager` has already removed the state entry, so `peer-manager stop <name>`
  answers *"not found"* while the process runs on. This box's fleet policy denies `kill` to an
  agent seat **outright, by pattern and by PID** (`~/.claude/hooks/block-process-kill.sh`), and
  `podman stop` on the container is refused as the same action by another route — correctly, since
  a seat cannot prove whose container it is. **So the only move is: pick new ports and record the
  orphans for the operator.** Four were held from one session's runs (`18453`, `18457`–`18459`)
  plus three from a bisect (`18487`–`18489`). The standing rule *"reap after a non-zero exit,
  before re-measuring"* is **not performable by an agent seat on this box** — what is
  performable is the pre-flight (`ss -ltn` plus a grep of both trees) and a fresh port block.
  Asked of go in `ROUTING-2026-10-15-a` §6: `peer-manager stop` should fall back to the
  deterministic `entity-pm-<name>` container when the state entry is gone.

- ⭐ **A GATE ROW THAT DIALS A PUBLISHED ADDRESS NEEDS THE LISTENER *ON BY DEFAULT*, BECAUSE THE
  HARNESS FLAGS IT FOR SOME TARGETS AND NOT OTHERS.** *2026-10-29. Enforcement point: the CLI
  opens the §6.5.2b listener with no flag to enable it; `--no-websocket` turns it off and
  `--ws-url` names an advertised address.*
  `validate-complete.sh`'s `ws_peer_args()` is `case "$TYPE" in rust) echo "--ws-addr …"`, so a
  **python** target is passed nothing — and `negotiation.floor_websocket_listener` lists the
  target's transport prefix, takes the `websocket` profile's URL and dials it, with *"no
  published profile → FAIL"*. A listener behind a flag the harness does not pass for this
  target is a listener the row cannot see.
  ⚠ And the two facts that make the published address reachable at all: peer-manager runs the
  container with **`--network host`**, so `127.0.0.1` inside it is the host's loopback; and the
  core-profile passes bind `127.0.0.1` rather than `0.0.0.0`, which matters because
  post-`0.8.3.30` B §3a item 3 forbids publishing an unspecified address — a `0.0.0.0` bind
  publishes **nothing** and the row then fails for a reason that has nothing to do with the
  listener.

- **BUILT AHEAD OF THE ORACLE, A RED ROW MAY BE AN ARM THE AMENDMENT RETIRES: READ THE FAILURE TEXT, AND NAME IT IN THE
  PACKET.** *Candidate, 2026-12-18, per-file DRAFT 11 at `58c3f52`. Enforcement point: the packet's §2 table, which
  quotes each red's failure line against the clause that retires it (py `-18-d` P-18d-1).* §19.5 (*a pick that writes
  nothing mints nothing*) turned two of go's §18.4 rows red at py, both at their `target-wins` arm, each saying *"want
  one version"*. That is the arm §19.5 retires, and go had not yet built it. Before calling a red expected, check its
  failure text names only the retired arm, so that the other arms of the same row are still shown passing, and route
  the retarget to the oracle's owner. Reading the count alone would have shipped either a regression or a false alarm.
