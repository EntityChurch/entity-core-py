# Build, toolchain and environment

**When to open this:** Open this when the container build fails somewhere you do not recognise, when a lint class looks cosmetic, or before any bulk file operation.

The venv, the podman cache, ruff's non-cosmetic classes, and the shell hazards that have cost real work here.

> These entries were moved verbatim out of `AGENTS.md`. Each is a finding with a
> mechanism and, where one exists, a named enforcement point. An entry that could
> become a check should become one — and then it leaves this file.

---

- ⛔ **`make test` RUNS AS ROOT. A PERMISSION FIXTURE THAT SKIPS UNDER ROOT SKIPS AT THE GATE AGENTS.MD CITES.**
  *2026-12-16. Enforcement point: the skip count itself, read against AGENTS.md's named set; the rows'
  `_unreadable`/`_shut` helpers.* The Dockerfile's `dev` stage builds from `builder`; `USER entity` belongs to the
  runtime stage. A mode-000 file is readable to root, so HFS-12's two rows (12-15) and the watcher's three (12-16)
  skipped in `make test` while passing locally: 81 skips became 86, five of them outside the expected set. Keep the
  real `chmod`, and where the euid is 0 inject the kernel's `EACCES` for that one path. Normalize the path before
  comparing: `list` passes a trailing slash.

- ⚠ **RUFF FROM THE DEV IMAGE: PIPE THE FILE ON STDIN. MOUNTING THE REPO RUNS `uv sync` INTO THE HOST'S `.venv`.**
  *2026-12-18. Enforcement point: `scripts/ruff-delta.sh` already pipes; this is for the one-off.* `podman run -v
  $PWD:/w -w /w entity-core-py-dev ruff check <f>` printed `Uninstalled 4 packages … Installed 4 packages`: the
  image's entry rebuilt the four workspace packages into the mounted `.venv` before ruff ran. The next local `uv run`
  re-synced it and nothing broke, but it was a write to the host's environment from a read. Use `podman run --rm -i
  entity-core-py-dev ruff check --output-format concise --stdin-filename <f> - < <f>`.

- ⚠ **`ruff check --fix` OVER A DIRECTORY FIXES EVERY FILE IN IT, NOT THE ONES YOU TOUCHED.** *2026-12-14.
  Enforcement point: `make lint-delta-native` names each file whose count moved; `git diff --stat` shows the rest.* A
  `--select I001,F401 --fix tests/`, run to sort the import a mechanical rewrite had added to 86 files, rewrote 191:
  pre-existing unsorted blocks and unused imports in files nobody had touched. Pass the file list, and only the files
  whose count your change moved (`git show HEAD:<f> | ruff check --stdin-filename <f> -` is the before).

- ⚠ **PARALLEL AGENT SUITES COLLIDE ON FIXED TEST PORTS. READ `Errno 98` AS THE HOST, AND RE-RUN THE FILE ALONE.**
  *2026-12-09, nine worktree agents. Enforcement point: none; `make test` runs serially and is unaffected. The fix
  is ephemeral ports (`19101` and `19411` are each claimed by several files under `tests/integration/`).* Every agent
  reported one to ten `address already in use` errors in its full run, each gone when the file ran alone. A new
  integration test binds port 0. **SendMessage was unavailable in this session**, so a follow-up to a finished agent
  is a fresh agent with the whole brief; all nine briefs this round carried the fast-forward-to-`dev` line, and all
  nine agents reported a `dev` base.

- ⛔ **A BACKGROUND COMMAND CAN BE REPORTED "COMPLETED" WHILE IT IS STILL RUNNING. READ ITS `rc=` LINE OR WAIT ON
  `/proc/<pid>`, NEVER ON THE NOTICE.**
  *2026-12-09, the `d5f4d5cb` round. Enforcement point: every long run here appends `echo "<name> rc=$?"` to its log;
  a log with no `rc=` line is a run that has not ended.*
  Twice in one session a task notice said *completed (exit code 0)* for a command whose process was minutes into its
  work: the full suite at 20%, and `validate-complete.sh` mid-pass. Read as finished, the first looked like a hang at
  20% and nearly sent the session hunting a defect that did not exist. `ps -eo pid,etime,args` shows the truth; to
  block until it ends, `while [ -e /proc/<pid> ]; do sleep 20; done`. **Not `kill -0 <pid>`**: the fleet's kill hook
  denies the pattern even as a probe.

- ⚠ **EDITING A SOURCE FILE WHILE THE FULL SUITE RUNS REDDENS THE `inspect.getsource` ROWS. RE-RUN THE REDS BEFORE
  READING THEM.**
  *2026-11-30. Enforcement point: none mechanical.*
  Four rows (`test_outbound_sub_dispatch_authorization_pd2.py::TestTheStructureOfTheCheck`, `test_published_root.py`)
  read `peer.py` with `inspect.getsource`, which re-reads the file at call time against line numbers taken at import.
  An edit mid-run shifted them and they failed with *"substring not found"*; all four passed on a re-run. **A red from
  a structural row in a file you just touched is the edit, until a re-run says otherwise.**

- ⛔ **A FUNCTION-LOCAL `import X` ANYWHERE IN A FUNCTION MAKES `X` LOCAL FOR THE WHOLE FUNCTION. AN EARLIER USE OF THE
  MODULE-LEVEL `X` THEN RAISES `UnboundLocalError`, AND THE PEER ANSWERS `500`.**
  *2026-11-30, G2. Enforcement point: none mechanical (ruff does not flag it here); the rows it broke were
  `test_carried_request_draft3.py::test_a_root_that_does_not_decode_as_an_execute_is_400` and one in
  `test_closed_wrapper_and_the_name_draft7.py`.*
  `_handle_connection` is ~900 lines and already used `readable_request_id` from the module import. A local
  `from … import readable_request_id` added 250 lines below shadowed it for the whole function. **Before adding a
  local import in a long function, grep the module's imports for the name.**


- ⛔ **TWO IMAGE BUILDS AT ONCE FIGHT OVER THE uv CACHE MOUNT, AND THE LOSER FAILS AS `Permission denied`.**
  *2026-11-28. Enforcement point: none mechanical. The candidate is a `flock` around `make build`'s `podman build`.*
  `make test` was started in the background and `validate-complete.sh python` right after it. Both build an image
  against `--mount=type=cache,id=entity-core-py-uv`, and the validator's `uv sync` failed: *"Failed to write to the
  distribution cache … `entity_sdk-0.10.0-py3-none-any.whl`: Permission denied (os error 13)"*. That pass's log reads
  like a broken build and is not one: the next build, alone, succeeded. **That run is void, not a failure.**
  **Run the validator after `make test` finishes, never alongside it**, because the validator calls `make build` in
  this tree. The load costs you too: under the validator's load, `make test` failed
  `test_result_delivery_spends_the_deliver_token.py::test_a_result_delivers_under_the_token_the_recipient_minted`,
  whose `_eventually` gives an async inbox delivery 3 s of wall clock. The row passed 5/5 locally, and `make test`
  passed when run alone. **A wall-clock row that fails only under load is the load, so re-run it alone before you bisect.**

- ⛔ **`git add -A` IN THE MAIN TREE STAGES A RUNNING AGENT'S WORKTREE AS AN EMBEDDED
  GITLINK.** *2026-11-07. Enforcement point: `.gitignore` → `.claude/worktrees/`.*
  An `isolation: worktree` sub-agent checks out under `.claude/worktrees/agent-*`, inside this
  repo. A tree-wide `git add -A` then commits each as a gitlink (git prints *"adding embedded
  git repository"* and commits anyway). Caught before push and amended out. The container
  build was never at risk — `.dockerignore` already excludes `.claude` — so only the commit
  carried it. **Stage paths, or keep the ignore.**

- ⚠ **AN `isolation: worktree` SUB-AGENT STARTS FROM `origin/HEAD`, WHICH IS `master`, NOT
  FROM `dev`.** *Candidate, 2026-11-19. Enforcement point: the brief. Tell the agent to check
  `git merge-base --is-ancestor dev HEAD` first, and land its work by cherry-pick onto `dev`.*
  The durability-retirement agent's worktree opened at `0680cb2` (`master`), 215 commits
  behind `dev` @ `c253287`. The agent noticed and fast-forwarded before editing, so its
  `a1a3579` sat on `dev` and cherry-picked cleanly as `7588e18`. **Had it not noticed, it
  would have edited a tree without -K and our last two rounds,** and its *"N references
  removed"* and test counts would have described a different codebase. Nothing in the
  agent's report would show that except its base sha.
  **Bit again 2026-12-09, at all seven of a round's agents**, each cut at `43e449b` (`master`),
  72 commits behind `dev`. **Six of the seven briefs did not carry the check this entry names
  as its enforcement point**; every agent noticed and fast-forwarded on its own. The
  enforcement point is a sentence the briefing seat has to remember, and it was forgotten six
  times in one message. Put *"fast-forward your branch to `dev` first and report the base"* in
  every worktree brief, and read the base sha in each report before cherry-picking.


- ⭐⭐ **`df` SAYS 73 GiB FREE AND EVERY WRITE FAILS `ENOSPC`: ON BTRFS THE NUMBER TO READ IS
  METADATA, AND THE SECOND ONE IS *DEVICE UNALLOCATED*.**
  *2026-11-05. Enforcement point: `btrfs filesystem usage /` before blaming a build, a podman
  error or a test timeout on the repo.*
  Mid-session every write to the repo began failing — `cat > file` ENOSPC, `git add` *"could
  not write index"*, ruff *"failed to persist temporary file"*, podman *"loading primary layer
  store data: … no space left on device"*, and a `make build` failure **inside** a cohort gate
  run. `df -h` said **93% used, 73 GiB available**, which is why the first reading was *the
  repo is fine, something else is wrong.*
  The real state: `Metadata,DUP: Size:23.01GiB, Used:22.50GiB (97.81%)` with
  `Device unallocated: 1.00MiB`. **Data space is free, metadata chunks are full, and btrfs
  cannot allocate another chunk because the device is fully allocated** — so anything needing
  metadata (a new file, a git index, a rename) fails while `df` reports plenty.
  ⚠ **`df -i` is NO help and looks reassuring**: btrfs reports `Inodes 0 / IFree 0`, which
  tools render as *no limit*.
  ⭐ **What recovers it without root, in order of how much it buys:** `podman image prune -f`
  — **metadata 97.8% → 46.3% and data 91.7% → 76.5% in one command**, because every seat's gate
  run leaves dangling build layers and several were holding GiB each. Then the small-file
  sweeps: `uv cache prune` (28 757 files), `.pytest_cache`, `__pycache__`. **What actually fixes
  the allocation is `btrfs balance`, which needs root** — an operator ask, not a session task.
  ⭐ **2026-12-17, the fourth instance, and the check paid for itself:** the gate's own py build died in `uv sync` with
  *"No module named 'hatchling.build'"*. `scripts/check-uv-archive-cache.sh` named six truncated entries
  (`hatchling` 16 of 67, `packaging` 0 of 22, …) in one run, `--fix` removed them, and the gate re-ran. Minutes, not a
  session.
  ⛔ **And it poisons measurements before it blocks them.** Pass 7 of a gate run showed rows
  timing out at exactly 20 s with the peer at 14% CPU — reading like a slow peer or a new
  regression. It was the filesystem. **Before attributing a timeout to your diff, check this
  and check for a second gate on the box.**

- ⚠ **THE `make test` NUMBER IN `AGENTS.md` GOES STALE SILENTLY, AND THE TWO MEASURED
  INSTANCES ARE THE REASON THE RULE EXISTS.**
  *Moved out of `AGENTS.md` 2026-11-03 to keep that file under its 30 KiB cap; the rule itself
  stays there, because a newcomer needs it before their first change. Enforcement point: none
  yet — this is the candidate for a check that compares the cited number against a fresh run.*
  It read **`4758 @ 2026-09-17`** while the suite had grown by **664** tests, and
  **`5725 @ 2026-10-20`** through the whole C/D item pass. **Re-measure in the same session as
  anything that adds tests**, and cite the container number: a count nobody re-ran reads
  exactly like a count that is current.

- ⭐⭐ **A CHECK DERIVED FROM ONE INSTANCE ENCODES THAT INSTANCE'S SHAPE, NOT THE MECHANISM —
  AND THE TRUNCATED-uv-CACHE CHECK THEN REPORTED AN INTACT CACHE WHILE THE BUILD KEPT FAILING.**
  *2026-11-02, third instance of the truncated-`archive-v0` failure. Enforcement point:
  `scripts/check-uv-archive-cache.sh`, predicate widened from "no `.py` at all" to "fewer
  `.py` than its own `RECORD` lists".*
  The script written for instance two asked *"the package directory has files and none of them
  is a `.py`"*. Instance three was `AttributeError: module 'pathspec' has no attribute
  'GitIgnoreSpec'` — the same mechanism, **partially** truncated: `pathspec/` held **3** of
  the 31 `.py` files its `RECORD` lists. `__init__.py` was present, `import pathspec` worked,
  and the script printed *"uv archive cache looks intact"* while `uv sync --frozen` died on
  the next line.
  ⛔ **The reason the narrow predicate shipped is the instructive part: in both earlier
  instances the truncation happened to be TOTAL, so *zero* and *short* were indistinguishable
  in all the evidence that existed.** The entry above it even records the first draft being
  wrong in the *other* direction and being corrected against the `RECORD` — and the correction
  stopped at *"the `RECORD` lists at least one `.py`"* when it could have gone one word
  further to *"lists N and we have fewer"*. **Counting cost nothing: the `RECORD` was already
  open.**
  ⭐ **And the widened check found the NEXT failure in the same pass** — `hatchling`, 16 of 67
  — which the memory entry had predicted as a separate iteration (*"the build then surfaced
  the next corrupt one, so expect to iterate"*). One run instead of three.
  ⚠ **The transferable rule, which is not about caches:** when you turn a finding into a
  check, write the predicate against the **mechanism you can name** (a half-written unpack),
  not against the **symptom you observed** (an empty directory). If you cannot tell the two
  apart from the instances you have, say so in the check — then the next instance widens it
  instead of silently passing it. The three truncated sets were also three *different* sets of
  packages, which is why neither this check nor the memory entry keys on package names.

- ⛔⛔ **`git stash -q && <linter> && git stash pop -q` DOES NOT POP — AND THE GATE THEN RUNS
  AGAINST A TREE WITH NONE OF YOUR WORK IN IT.**
  *2026-10-20, measuring the ruff delta mid-round. Enforcement point: use `;` between a stash
  and its pop, or `git stash pop || true` — and **`git status` before citing any measurement
  taken across a stash.***
  The one-liner was `git stash -q && ruff check . --statistics > base && git stash pop -q`.
  **`ruff` exits non-zero whenever it finds anything**, and this tree stands at ~725 findings,
  so it *always* exits non-zero — the `&&` short-circuits and the pop **never runs**. The
  working tree is left clean, the stash silently holds every tracked change, and the only
  visible symptom is that `git status --short` shows one untracked file where it should show
  twelve.
  ⛔ **The cost here was a `validate-complete.sh` run started minutes later.** `peer-manager`
  builds the py image **from the working tree**, so the gate measured the parent commit while
  reporting as a run of the round's work. Caught by `git status` before any number was cited,
  but *only* because the next command happened to be one — nothing in either tool's output says
  the tree moved.
  **Why this shape in particular.** Every instinct says the dangerous command is the `stash`;
  it is not. The stash worked. The failure is that **the restore is guarded by the exit code of
  a tool whose job is to exit non-zero**, and linters, test runners, `grep` and `diff` are all
  in that family — which is most of what anyone puts between a stash and a pop. A `&&` chain is
  the wrong connector for a cleanup step, always: cleanup must run **whether or not** the
  middle succeeded.
  ⚠ **And it is silent in the flattering direction.** A tree with your changes missing *builds
  and tests fine* — it is the last commit, which was green. Nothing errors. The suite passes.
  The gate passes. **A green measurement of the wrong tree looks exactly like a green
  measurement**, which is the same class as the `ENTITY_PYTHON_DIR` bisect that measured the
  new code in an old worktree and produced the expected answer for the wrong reason.

- ⛔ **A TEST THAT READS A SIBLING REPO MUST SKIP AT RUNTIME, NEVER AT COLLECTION — AND `make
  test` IS THE GATE FOR *COLLECTABILITY* AS WELL AS FOR RESULTS.**
  *2026-10-18, building the `plain` binding's cohort-vector rows. Enforcement point:
  `tests/conformance/test_plain_binding_vectors.py::_rows`'s docstring, and the shape of
  `test_ecs_handshake_vectors.py` beside it.*

  A vector file lives in `../entity-core-protocol/`, so the rows that drive it must degrade
  when the sibling is not checked out. The obvious spelling is a module-level loader feeding
  `@pytest.mark.parametrize`:

  ```python
  def _rows():
      if not _VECTORS.exists():
          pytest.skip("the oracle is not checked out")   # ← at COLLECT time
      return json.loads(_VECTORS.read_text())["vectors"]

  @pytest.mark.parametrize("row", _rows())               # ← evaluated at import
  ```

  **`pytest.skip` outside a test skips the whole module, which pytest reports as a collection
  ERROR, not a skip.** So `make test` went from green to `1 error in 4.25s` — the suite did not
  run at all — while the local `uv run pytest` stayed green, **because the local run can see the
  sibling on disk and the container cannot.**

  ⚠ **The divergence is the lesson, not the API detail.** Every other sibling-reading hazard in
  this repo is about *results* (a peer that is not running, a vector that is not pulled), and
  the remedy is always "skip loudly". This one is about **import**: a row that cannot be
  collected takes 5,685 unrelated rows with it, and the only instrument that sees it is the
  container. `AGENTS.md` says *"cite the container number — `make test` is the gate"*; this is
  the sharper form — **run it before claiming a round is green, because it is the only place
  the sibling trees are absent.**

  ⭐ **The right shape is to load INSIDE the test** and loop there, which is what
  `test_ecs_handshake_vectors.py` has always done. Parametrizing over an oracle buys per-row
  test ids and costs collectability; looping inside buys collectability and costs the ids. At a
  seat whose gate runs in a container with no siblings, that trade has one answer.

- ⛔ **`make check` IS NOT GREEN AND HAS NOT BEEN — `make lint` fails with ~800 errors, and
  `AGENTS.md` calls it "the green gate".** *2026-10-02, measured.*
  Measured at the pre-work baseline `6165e83`: **827** ruff errors (`ruff check .`, the exact
  command `make lint` runs). At `92c7b60` after the `0.8.3.23` build: **816** — this work
  *reduced* it by 11, and it was already failing by 827 before anything was touched.
  `make lint` exits 1, so **`make check` = lint + test exits 1**, so nobody can have been
  running the gate `AGENTS.md` names as the one that gates a change.
  The errors are the ordinary ruff selection the repo configures itself (`E,F,I,N,W,B,UP`) —
  mostly `I001` import ordering, `F401` unused imports, `UP037` quoted annotations, `B904`
  bare re-raise. Nothing structural; just never swept.
  ⚠ **This is the "stale build-state claim" class `AGENTS.md` itself names** as the thing
  conformance does not catch: *"It does not catch process drift, stale build-state claims,
  unaccounted accumulation."* A doc sentence asserting a gate is green is exactly as reliable
  as the last time someone ran it, and the whole repo has been citing `make test` (which **is**
  green: `4955 passed, 58 skipped`) as though it were `make check`.
  **The discipline while it is red:** a change cannot be gated on `make lint` passing, so gate
  on **delta instead** — `ruff check <files you touched>` before and after, and keep the count
  from rising. That is what this build did (zero net new errors across six commits), and it is
  the only honest reading available until the backlog is swept.
  **Owed:** either sweep it (`ruff check --fix .` handles ~620 of the 816 mechanically, and the
  remainder are small) and make the claim true, or amend `AGENTS.md` to stop calling it green.
  **Not done here** — an 800-error sweep is its own change with its own review, and burying it
  inside a protocol build is how a diff becomes unreviewable.

- **The Bash tool's working directory persists between calls, and a relative `rm -rf` is where
  that becomes destructive.** *Candidate, 2026-08-22 — cost: the entire `docs/` tree, recovered
  from git in one command because it was committed.* A `cd docs/status` inside one call was still
  in effect two calls later; a cleanup line reading `ls -d docs && rm -rf docs`, written believing
  the shell was in a nested stray directory, executed at **repo root** and deleted every doc in
  the repo. Everything tracked came back with `git checkout -- docs`; the one uncommitted edit did
  not. Three standing consequences, and the first is the one with teeth:
  1. **Never `rm` a relative path.** The tool's own guidance says a compound `cd` can trip
     permissions — the sharper reason is that it silently changes what every later relative path
     means. Absolute paths only, and prefer `git mv` / `git rm` so the operation is reversible by
     the thing that already tracks it.
  2. **`git checkout -- <path>` is a real undo only for committed work** — the same trap as the
     mutation discipline's *"mutate a committed file"*, arriving from the cleanup side. Commit
     before any bulk file operation, not after.
  3. A directory existing is not evidence it is the one you meant. `ls -d docs` succeeded because
     `docs/` exists **everywhere** in this repo's subtree; the check confirmed the name, never the
     location. When a guard and the action share a relative path, the guard tests nothing.

- **The canonical build trusts a host cache it does not own, and a partially-reaped cache entry
  fails as a bug in an unrelated package.** *Candidate, 2026-08-30 — cost: `make build` red on this
  box, and a sibling seat reporting our repo as unbuildable.* `entity-core-go` could not measure a
  python peer at all and routed it as *"python's `uv.lock` / build backend needs fixing"*. **It was
  neither.** The identical `uv sync --frozen --no-dev --all-packages --no-editable` succeeds in a
  clean container with no cache mount — that control is what proves the manifests were never the
  problem. The failure is that buildah puts `--mount=type=cache` under **`/var/tmp`**, which Fedora
  reaps at 30 days (`q /var/tmp 1777 root root 30d`, `/usr/lib/tmpfiles.d/tmp.conf`), and the reap is
  **partial**: it removed `trove_classifiers/__init__.py` (43 577 bytes, still listed in the entry's
  own `RECORD`) while leaving the package directory, `py.typed` and the whole `dist-info` in place.
  uv re-uses the archive entry without validating it, and **an empty package directory imports
  cleanly as a PEP 420 namespace package** — so hatchling got a module with zero attributes and died
  on `AttributeError: module 'trove_classifiers' has no attribute 'classifiers'`, a message that
  names a third-party package and points nowhere near the cause. Measured: 99 of 1232 archive
  entries were damaged, every one on the far side of the 30-day line and every intact one inside it.
  **Two things to carry, and the second is the one with teeth:**
  1. **A dependency floats unless the lockfile contains it.** `uv.lock` has **zero** occurrences of
     `hatchling` or `trove-classifiers`: `--frozen` freezes *runtime* deps, while the build backend
     is resolved fresh in an isolated build env. The Dockerfile already documents this class getting
     us once (uv 0.9.30, hatchling's build venv missing `packaging`) and the fix then was to pin
     **uv** — which addressed that instance's proximate cause and left the floating surface open.
     Second instance, different package, same surface.
  2. **A shared cache is shared blast radius.** The mount was keyed only by target path, so every
     podman build by this user shared one cache and inherited one reaping. The mount now carries an
     explicit `id=entity-core-py-uv`, which is the fix that made `make build` green — *and it is
     isolation, not immunity: the new namespace is still under `/var/tmp` and will age out the same
     way.* **The durable check is the diagnostic one:** when a container build fails inside a package
     you do not depend on directly, re-run the same command in a clean container with **no cache
     mount** before believing anything about your manifests. That control costs one command and
     inverts the diagnosis.
  **And the routed claim about us was wrong in the flattering-to-nobody direction** — the standing
  *"a routed report's claims about our repo are hearsay"* rule, with our **build** as the subject
  rather than our architecture, coverage, version, or filing record. Their measurement (*the peer
  does not build here*) was correct and reproducible; their **attribution** was not, and it named a
  file that is fine.

- **F821 is not part of the deferred ruff sweep, and a broad `except` is where it hides.**
  *Ratified 2026-08-17 — bit us twice in one pass, in two different shapes.* `make check`
  is red on ~660 findings deliberately deferred, but F821 does not report style: it reports
  a name that is not bound. Two of the 16 were live bugs and **neither was reachable by the
  suite**: `compare_types_with_peer` compared against an unbound `remote_hash`, covered only
  by `tests/interop/` (skipped without a live Rust peer); `_link_content_hash` called an
  unimported `Entity` **inside its own `except Exception`**, so the documented recompute
  fallback returned `None` every time and CAP-FREEZE-1's cross-format check silently
  abstained. The second shape is the dangerous one — *a `NameError` swallowed by a broad
  `except` turns a security check into a no-op with no moment at which it looks wrong.*
  Enforcement point: `tests/unit/test_undefined_names.py`, ratcheted at **zero**, with a
  missing `ruff` failing rather than skipping so the gate cannot read green by not running.
  **Corollary for the other 645:** before dismissing a lint class as cosmetic, ask which of
  its findings would be *invisible at runtime* — that subset is not cosmetic.

- **`uv run` refuses outright when the host has no Python 3.12, and it is not a repo
  problem.** *Moved out of `AGENTS.md` 2026-11-02, when that file crossed its 30 KiB cap —
  this is a tier-3 fact by the stated rule: you need it when you hit it, not before your
  first change.*
  `.python-version` pins **3.12** and a 3.11 venv is a common state on this host. The message
  is *"No interpreter found for Python 3.12"*. Either `uv python install 3.12`, or drive the
  venv directly — **`.venv/bin/python -m pytest`**, which is what every local measurement in
  this repo's recent status docs actually used. **`make test` is unaffected**: the container
  pins 3.12 too, which is the whole point of the canonical path needing only `make` +
  `podman`.
  ⚠ Related but distinct from the stale-venv entry below: that one is a venv missing a
  *package*, this one is `uv` declining to select an *interpreter*. Same command, two
  failures, different fixes.

- **A stale venv is a false green that only subprocess tests can see.** *2026-08-17.*
  All six package registrations for `entity-sdk` were correct in the files, but the local
  `.venv` had never installed it. `[tool.pytest.ini_options] pythonpath` makes a package
  importable **in-process**, so 3482 tests passed while the three tests that spawn the CLI
  via `python -m entity_cli.main` failed with `ModuleNotFoundError: entity_sdk`. Fix is
  `uv sync`; note `uv run` may refuse on the `.python-version` pin (3.12) when the venv is
  3.11 — `uv sync --python .venv/bin/python`, or invoke tools as `.venv/bin/python -m …`.
  **The general form:** a green in-process suite says nothing about packaging. The
  subprocess tests are the only ones that exercise it, so a failure there is a packaging
  claim, not a flake — check `ls .venv/lib/*/site-packages | grep entity` before theorising.

---

## A corrupt `uv` archive-cache entry reports itself as a missing build dependency (2026-10-01)

**`make test` failed at the image build, before a single test ran:**

```
ModuleNotFoundError: No module named 'packaging.version'
hint: This error likely indicates that `entity-cli@0.10.0` depends on
      `packaging.version`, but doesn't declare it as a build dependency.
```

**The hint is wrong and it is wrong in the expensive direction.** `hatchling` declares
`packaging>=24.2`; `entity-cli` declares nothing missing; the identical
`uv sync --frozen --no-dev --all-packages --no-editable` succeeded on the host into a fresh
env. Following the hint leads to adding a `[tool.uv.extra-build-dependencies]` entry for a
dependency that is already correctly declared one level down.

**The actual cause: truncated unpacked wheels in the container's `uv` archive cache.** The
tell is in the exception, not the hint — `No module named 'packaging.version'`, not
`'packaging'`. The package directory **exists** and its submodule does not, which is what a
half-written unpack looks like:

```bash
C=/var/tmp/buildah-cache-1000/<hash>/archive-v0   # the one with builds-v0/ + sdists-v9/
ls $C/*/packaging          # one entry had 2 files; the good one has 17
```

Six entries were truncated — `packaging`, `pathspec`, `tomlkit`, `trove_classifiers`,
`pluggy`, `hatchling`, `editables` — each with a healthy twin in the same cache, so it was one
truncation event (interrupted build or a full disk), not drift. Removing the named entries
cleared it; the build then surfaced the **next** corrupt one, so expect to iterate. Two
sibling directories were already set aside as `*.corrupt-20260823` and `*.aside-20260823`,
which means buildah has seen this here before.

**Finding them is a one-liner, and the predicate is py-file count, not directory presence:**

```bash
C=/var/tmp/buildah-cache-1000/<hash>/archive-v0
for pkg in pathspec tomlkit trove_classifiers pluggy packaging hatchling editables; do
  for d in $C/*/$pkg; do echo "$pkg $(basename $(dirname $d)): $(find $d -name '*.py'|wc -l) py"; done
done
```

⚠ **Do not bulk-`rm` `archive-v0`.** It is shared scratch under `/var/tmp` and a sweep of it
was (correctly) refused as too broad. Delete the specific entries you can *name and show to
be truncated*; everything else re-downloads for no benefit.

### Why the `Dockerfile`'s `UV_VERSION` pin exists, and why it did not help

The pin's comment describes **this exact symptom** and attributes it to uv drifting onto
0.9.30. The pin is in place at `UV_VERSION=0.10.12` and the failure happened anyway — and the
host reproduced the build *successfully* on the same uv version. **So uv was never the
variable.** A misleading error message produced a fix one layer away from the cause, and the
fix then looked like it worked because clearing the image also cleared the cache.

**The transferable rule: when `uv` blames a declaration, check the declaration before you
believe it.** One `grep` of the named package's `METADATA` for `Requires-Dist` settles it, and
if the declaration is right the fault is in the cache or the unpack, not in your
`pyproject.toml`.

---

- ⭐⭐ **THE TRUNCATED-uv-CACHE FAILURE RECURRED, THE ENTRY ABOVE ALREADY NAMED THE PACKAGE AND
  THE DIAGNOSTIC, AND IT WAS RE-DERIVED FROM SCRATCH ANYWAY. SO IT IS A SCRIPT NOW.**
  *2026-10-29, second instance. Enforcement point: `scripts/check-uv-archive-cache.sh`
  (`--fix` removes only entries it can name and show to be truncated).*
  `make test` died in `uv sync --frozen` with `AttributeError: module 'trove_classifiers' has
  no attribute 'classifiers'` — the **same** package the entry above lists, with the same
  mechanism: the `archive-v0` entry held `trove_classifiers/py.typed` and no `__init__.py`, so
  the import succeeded as a namespace package. Everything above was correct and the session
  still spent a diagnosis on it, because `AGENTS.md`'s trigger (*open this before you debug the
  build*) fires only if you decide you are debugging the build — and `make test` failing after
  a large diff reads as *debug the diff*.
  **The transferable rule: a memory entry whose trigger is a judgement call should become a
  command the failure points at.** The remedy is unchanged; what was missing was a path from
  the symptom to the entry that does not require recognising the symptom first.
  ⛔ **And the script's first draft reported a CLEAN cache as broken, which is worse than no
  check.** *"A package directory with no `.py`"* flagged **eleven** entries in a bucket `du`
  reports as 0 bytes — a dead placeholder, every package directory empty — and would have sent
  the next reader deleting cache entries for nothing. The discriminator is the entry's own
  `RECORD`: it lists at least one `.py`, the package directory **has** files, and none of them
  is a `.py`. Checked against what the entry claims about itself rather than against a list of
  package names, because the six truncated the first time and the one truncated the second were
  **different sets**.
  ⚠ Two other facts worth not re-deriving: `podman build --no-cache` does **not** clear a
  `--mount=type=cache` volume (it rebuilds every layer against the same poisoned cache and
  fails identically), and reproducing the failure **at the pre-session tip** is what attributes
  it — one `git worktree add --detach <old-tip>` plus `make build` settles *is this my diff* in
  one command.

- **AN AGENT WORKTREE STARTS AT A MASTER-SIDE COMMIT, 221 BEHIND `dev` — EVERY ONE OF FIVE HAD TO FAST-FORWARD.**
  *2026-11-20. Enforcement point: the delegation prompt — tell the agent to check `git log -1` against `dev` and
  fast-forward before any edit.* `isolation: worktree` checked out `0680cb2`, not `dev`'s tip. All five build agents
  noticed and fast-forwarded; one that did not would have built against a tree missing the whole -K line and produced a
  branch that conflicts with everything. **And never type a person's address into a command:** a hand-written
  `Signed-off-by:` on a merge tripped the operator's email guard; `git merge --signoff` and `git commit -s` take the
  identity from git config.

- **NEVER MOVE THE WORKING TREE WHILE `make test` IS BUILDING ITS IMAGE — take a ruff delta with `make lint-delta`.**
  *2026-11-25; recurred 2026-11-27; **recurred 2026-11-28 in a new shape**: not a stash but an edit, a rename made to clear a ruff finding while the image was still at its `COPY` steps. Stopped and rerun. Enforcement point: `make lint-delta` / `lint-delta-native`
  (`scripts/ruff-delta.sh`), which reads the base through `git show` and exits non-zero if any changed file got worse.*
  Both times a `git stash` / `stash pop` to compare ruff counts ran while a background `make test` was at its `COPY`
  steps, so the image might have held either tree and the run had to be stopped and repeated. The second time this
  entry already said so: prose did not stop it, so the motive is removed instead. Once the log shows the dev stage's
  `COPY` steps done, the image is fixed and edits are safe; before that, read only.
  ⛔ **Third time, second shape: this is a promotion candidate, and its real fix is not prose.** Owed: have `make test`
  build from a snapshot of the working tree (e.g. a `tar` of `git ls-files -co --exclude-standard` into a temp
  context), so an edit cannot race the image at all.

- **The host's podman store fills with `entity-core-py:src-<sha>` tags that go's peer-manager builds and never
  removes.** *2026-11-28: 98 tags; `/home` at 92%. Routed to go as P-28a-3.* `cmd/peer-manager/podman.go` tags every
  tip it measures. Removing ours is safe when no container uses them: keep `:latest`, `-dev:latest` and the tip's tag,
  `podman rmi` the rest. Shared layers mean that freed only ~3 GB; the bulk of the reclaimable space is other repos'.
