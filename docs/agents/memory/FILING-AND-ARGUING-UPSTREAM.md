# Filing spec ambiguities, and arguing a position into a ruling

**When to open this:** You are about to route a finding upstream, answer a cohort poll, or hold work pending a ruling.

What we send is somebody else's premise. These entries are the ways an outbound claim has been wrong here: a measurement that was real and diagnosed the wrong thing, a conclusion that was right for a wrong reason, a dichotomy that foreclosed the right answer, and a census that measured one seat and argued about the cohort.

**And the standing posture: a ruled-but-unfolded ruling is a thing to BUILD, not a thing to wait on.** Waiting contributes nothing to the fold and holds the cohort at two of three.

> These entries were moved verbatim out of `AGENTS.md`. Each is a finding with a
> mechanism and, where one exists, a named enforcement point. An entry that could
> become a check should become one — and then it leaves this file.

---

- ⭐⭐ **A FILING THAT ARGUES FROM WHAT THE CHECK PROTECTS MOVES THE TEXT. ONE THAT ARGUES FROM
  THE WORDING GETS TOLD WHAT THE WORDING MEANS.**
  *2026-11-05. Six filings ruled in one packet; compare `SA-PY-109` with `SA-PY-111`.*
  `SA-PY-109` said item 57's *"no `enumerate_live_*` walk returns an ended cert"* read
  literally would take a **recovered** controller out of §9.2's confinement set, which lets the
  compromised key sign under `public/` — and we built the divergence deliberately and said so.
  **Item 57 gained a bullet for it.** It is the only filing of the six where this implementation had not
  done what an item said, and the only one where the item changed.
  `SA-PY-111` traced two items to *"no reader can remove this cert"*, which was sound reasoning
  that ran one hop past where §7.2 puts the certs a contact actually holds. Ruled *the premise
  does not hold.*
  ⭐ **The rule: lead with the consequence, not the reading.** *"Read this way, X becomes
  possible"* is a claim about the system; *"this sentence contradicts that one"* is a claim
  about the prose, and the author resolves it by explaining the prose.
  ⚠ And for a composition argument: **get the data shape from wherever the spec actually states
  it**, not only from the two items being composed. §7.2 was one section away and decided it.

- ⭐ **ASK *HOW DO YOU PASS THIS* RATHER THAN *YOUR ROW IS WRONG*, AND A WRONG TRACE COSTS A
  PARAGRAPH INSTEAD OF A ROUND.**
  *2026-11-05, `G-PY-04b-1`. The precedent this implementation now follows by default.*
  We could not see how go's own fixture passed its item 55 control, traced it to *"retirable by
  nobody"*, and routed it **as a question with our trace and our own close attached** rather
  than as a defect report. go answered in three lines (item 55's first bullet, read
  unconditionally), arch confirmed our close is a conformant subset, and the cohort did not
  split. **The trace was wrong and nothing was lost.**
  ⚠ The mirror held the same round: go sent a **pointer** at our revoker branch, arch checked
  it against item 56's *Unchanged* bullet, and go withdrew it. **A pointer arriving with a
  packet is not a finding until someone checks it** — and the seat that checked this one was
  neither sender nor receiver. Do not delete a branch because a counterpart pointed at it.

- ⭐⭐ **WE WERE RIGHT ABOUT THE ANSWER AND WRONG ABOUT THE PROPERTY, AND A POSITION DEFENDED ON
  THE WRONG PROPERTY LASTS ONLY WHILE THE TWO COINCIDE.**
  *2026-11-03, core D DRAFT 3 / arch's `A-G-02f-1`, `PY-42`. Enforcement point:
  `test_companion_draft12_quorum.py::test_the_path_check_comes_before_admission` — renamed
  from `test_the_path_check_deliberately_stays_above_admission`, because the hold became the
  rule.*
  **We held `put`'s path check above admission and argued a leak**: a caller that may not write
  `P` could send the zero hash and tell a bound path from an unbound one by `409` versus `403`.
  Arch ruled our way and **rejected our reason**: *"py's reachability argument is not the
  reason — a caller refused at the path has already passed dispatch scope, so a `400` tells it
  nothing it lacked. The reason is the order."* Core §5.2 runs every authority step before the
  handler judges `params.data`; the path check is the handler's authority step and reads no
  part of `entity`.
  ⭐ **Holding the position was still right, and the hold is the reusable part.** The row was
  pinned as *"this implementation's position on an unruled question, so it is a decision rather than an
  accident"*, with *"if arch rules the other way, this row is the one that changes"* written in
  it. That is what made the ruling a one-line rename instead of an archaeology session.
  ⚠ **But a defence resting on a property the rule does not turn on is fragile in a way nothing
  measures**: had the leak argument ever conflicted with §5.2's order, we would have defended
  the leak. *State the rule you think you are implementing, not only the harm you think you are
  avoiding.*

- ⭐ **ARCH'S DESCRIPTION OF ANOTHER SEAT WAS WRONG THREE TIMES IN ONE PACKET, AND GO TOLD US SO
  — WHICH IS WHY WE CHECKED OUR OWN `put` ORDER BY READING THE DRAFT.**
  *2026-11-03, go `ROUTING-2026-11-03-c` §2 (`G-03c-1`) and arch's own §4 table.*
  **Arch's per-seat table read go's `put` order, its sync keeper and its `register`/`configure`
  retention as *unchanged* or *nearly done*; all three were real defects at go.** go relayed
  the table **with its own corrections attached** and asked both peers to *"check your own
  write-check order against D DRAFT 3 by reading it, not from arch's table."* Doing so found
  our order already right — and found that arch's *check* columns for py (item 41's first
  publish, item 42's bind order) were **two live defects and one unbuilt requirement**.
  ⭐ **The shape worth copying is go's, not arch's: relay a third party's reading of you WITH
  the places you know it is wrong about someone else.** *"The same reading may be wrong about
  you"* is a more useful sentence than a corrected table, because it tells the reader what to
  do.
  ⚠ **A *check* column is a request to measure, not a report that you are fine.** Three rounds
  running, arch's *check* has meant *defect* here.

- ⭐⭐⭐ **A FILING THAT OFFERS TWO EDITS AS *ALTERNATIVES* INVITES A CHOICE. `SA-PY-101`
  NEEDED BOTH, GOT BOTH, AND ONLY BECAUSE ARCH SAW THAT THEY WERE NOT ALTERNATIVES.**
  *2026-11-02. `SA-PY-101` filed and ruled the same day, as companion DRAFT 12 **item 38**.
  Enforcement point: `SA-PY-101`'s closure entry, and the `quorum_chain_forked` row in
  `tests/unit/test_status_code_hygiene_x10.py`'s `DEFINED` table.*
  Our *What upstream could rule* listed three numbered options: **(1)** define
  `quorum_chain_forked` as a `409` in QUORUM's status table, **(2)** pin `:verify` to `200
  valid: false` with a reason, **(3)** leave it to the implementation. Item 38 took **(1) and
  (2) together**, because they are not competing readings — they are **two operations
  answering one condition**, a write that refuses and a read that reports. Offering them as a
  menu was the one weak part of an otherwise well-aimed filing, and option **(3)** should not
  have been written down at all: we argued against it in the same breath (*"workable only
  because go's row already accepts either, which is itself the sign that the question is
  open"*), which makes it an option we did not want anyone to pick.
  ⭐ **The rule: enumerate the SURFACES the gap spans, not the choices available.** If a
  condition is reachable from a write and a read, a ruling that names one leaves the other
  split — and *split* is what three seats answering one write three ways looks like (go `500
  signer_set_resolve` → `409 conflict`, here `400 current_signer_set_failed`, rust unstated).
  ⚠ **This is the complement of the `SA-PY-79`…`-81` lesson, not a contradiction of it.**
  That one was *name the concrete edit and it gets ruled*; this one is *name every surface the
  edit has to cover.* Both are about reducing what the ruler has to infer.

- ⭐⭐ **ROUTING INSTEAD OF MINTING AN UNDEFINED CODE HAS NOW PAID OFF THREE TIMES, AND THE
  THIRD CAME BACK IN A SINGLE DAY.**
  *2026-11-02, `quorum_chain_forked` — after `branch_exists` and `cascade_depth_exceeded`
  (X-10 → V-1 and C-1). Enforcement point: `tests/unit/test_status_code_hygiene_x10.py`,
  which reddens on any emitted spelling absent from `DEFINED` and caught this one on its
  first run.*
  Item 31 said `current_signer_set` *"returns `error: quorum_chain_forked`"* and said nothing
  about the wire. Emitting that as a status `code` would have been **non-conformant** under
  core §3.3's *Default-code force* — an undefined spelling falls back to the status default —
  so this implementation answered `quorum:publish` with the existing `400 current_signer_set_failed`,
  carried the name in `:verify`'s `reason` where §3.3 does not govern it, and filed the ask.
  Item 38 then created QUORUM §6.6 with exactly the row we asked for.
  ⛔ **Item 38 states the cost of the other choice in the spec's own words:** *"under the
  landed text `quorum_chain_forked` was in no code set, so a seat that emitted it as a `code`
  was non-conformant without knowing it."* **Without knowing it** is the operative phrase —
  nothing in item 31 points at §3.3, so a seat reading only item 31 mints the code and passes
  its own tests.
  ⚠ **The asymmetry that makes this strategy correct: a repo that kept emitting the undefined
  spelling would have had nothing to route**, and one that deleted the ask along with the
  emission would have had nothing to point at when the fold came. **Fall back to the default,
  carry the name somewhere §3.3 does not govern, and file.**

- ⭐⭐⭐ **WE ARGUED A POSTURE FROM A PRINCIPLE THAT WAS TRUE, AND LOST, BECAUSE THE PRINCIPLE
  WAS NOT ABOUT THE THING AT STAKE. NAME THE PROPERTY A POSTURE PROTECTS, THEN CHECK THAT THE
  PROPERTY IS WHAT THE INPUT TOUCHES.**
  *2026-10-21. `SA-PY-98` was ours; arch decided it as **C-4** against what we shipped
  (`ROUTING-2026-10-20-b` §1). Enforcement point: the C-4 branch in
  `Peer._dispatch_local_execute`, whose comment states the corrected reasoning beside the
  withdrawn one, and `SA-PY-98`'s closure entry.*
  Our filing offered three readings and shipped the fail-closed one, on this argument: *an
  authorization gate that answers a transport code whenever it cannot reach its input has
  stopped failing closed.* **That sentence is true.** What it assumed is that there was a
  verdict to keep — and there was not: PD-2's input is the grant the **target** mints on
  connect, so a connect that failed means the check **never ran**, and reporting the unrelaxed
  denial reports a check that did not run. Two other seats reported the same structural fact
  about their own trees and arch ruled with them.
  **The property we were actually defending was *"no dial on an unauthorized dispatch"***, and
  C-4 does not touch it: only Dimension 4 is relaxable, so a denial on handlers, operations or
  resources never reaches a dial. We had that bound already, written and tested, and did not
  notice it was the whole of our interest.
  **The check, before arguing a posture upstream:** write the property in one sentence, then
  find the test that holds it. If the test still passes under the reading you are arguing
  against, you are defending a *code*, not a property — say so, and argue the diagnostic cost
  on its own terms instead of borrowing fail-closed's authority.

- ⭐⭐ **A COUNTERPART MEASURING ITS OWN TREE AND REPORTING "WE DO NOT HAVE YOUR BUG" IS WORTH
  MORE TO A RULING THAN A COUNTERPART AGREEING WITH YOU — AND BOTH SEATS DECLINED TO VOTE.**
  *2026-10-21, `SA-PY-98` → C-4. The artifacts: rust `ROUTING-2026-10-20-a` §6 and go
  `ROUTING-2026-10-20-a` §4.*
  Both seats accepted our argument **as stated**, then reported that the collision does not
  arise in their trees because their relays dial **before** the gate — rust pinning it with
  `an_unreachable_hop_is_unreachable_and_not_a_gate_refusal`, *mutation-verified by making the
  connect error return `Refused`, "which reproduces py's observable exactly"*. Neither took a
  position: rust said *"this is evidence, not a position … we cannot speak for a
  kernel-dispatching relay"*, and go said *"go takes no position among py's three options"* and
  then listed **its own two weak spots** so the evidence would not be overstated.
  **What moved the ruling was two independent structural measurements and a reproduction of our
  observable, from seats that refused to vote.** The lesson for our own packets is the shape to
  copy when a filing of ours lands on a counterpart: *measure your own tree against their
  claim, report what you find, name what your measurement cannot see, and do not supply a
  verdict that was asked of the specification's authors.*

- ⭐⭐ **AN ARGUMENT THAT A COUNTERPART'S *CONTROL* IS WRONG LANDS, AND IT CLOSES A RED YOU
  CANNOT CLOSE FROM YOUR OWN TREE.**
  *2026-10-19. Evidence: go `cac8606` — *"F128's control at a total-handler peer"* — and
  pass 1 going `1 F` → `0 F` at `fa80b4f` with no change of ours.*
  Last round pass 1's single red was `session_amend_f128_resource_admission_first`, whose
  **control** wanted `404 handler_not_found` at a path with no handler. This peer registers `*`,
  so every path has a handler and `handler_not_found` is **unconstructible** — and the validator
  already knew it, because it exempts §3.3's own 404 row as a *"total-handler declared SKIP"*.
  We routed that the control needed the same exemption rather than treating the red as ours. go
  adopted it.
  ⭐ **The move that worked: cite the counterpart's OWN existing exemption for the same
  posture.** Not *"your check is wrong"* but *"your check set already exempts this posture one
  row up, and for this reason."* A control is part of the check, so a control that cannot be
  satisfied by a conformant posture is a defect in the check — and the counterpart is the only
  seat that can fix it.
  ⚠ **Do not quietly satisfy an unsatisfiable control.** The alternative here was to stop
  registering `*`, which would have changed a deliberate posture to make someone else's row go
  green.

- ⭐ **A FILING THAT PROPOSES A RULING THE TEXT ALREADY MAKES GETS ANSWERED BY CITATION — SO
  LEAD WITH THE MEASUREMENT, WHICH IS THE PART NOBODY ELSE HAS.**
  *2026-10-19, `SA-PY-97` closed. Answer: go's relay §5 on arch's reading of §4.0a.*
  We filed `tls13`'s two substrate MUSTs as unbuildable from Python's stdlib and offered arch
  three options, arguing it should **not** name a second acceptable derivation. The answer cites
  §4's existing *"a different way to derive the binding value is a different binding, never a
  second method under this name"* — which is our own argument, already in the text — plus
  §4.0a's *"Optional"*. **Closed with no amendment, no code change and no backlog item:** a peer
  that cannot read the exporter does not register the binding and is conformant.
  ⭐ **The half that was worth sending was the capability table** — exporter ✗, negotiated group
  ✗, `set_groups` ✗, ALPN ✓, against an OpenSSL 3.5.4 that has all three — because it turns
  *"py has not built `tls13`"* into *"py cannot, and here is the layer where it stops."* That is
  what makes `PASS 8 NOT RUN` a reading rather than a gap.
  ⚠ **The question we attached to it is still unanswered and is the better question:** *does any
  other seat VERIFY the negotiated group, or do they all configure a preference and trust it?*
  §2 says those differ in terms. A seat that cannot build a rule at all is sometimes the one
  that notices the rule has two halves — and that observation does not belong in an ambiguities
  file, because it is about other seats' builds. Carried on the arch tracker.

- ⭐ **WHEN YOU HOLD A READING AGAINST A COUNTERPART, RECORD THE DIVERGENCE AT THE SITE — IT IS
  WHAT GETS IT RULED, AND YOU MAY LOSE.**
  *2026-10-19, D-16. The site:
  `capability/checking.py::inadmissible_resource_path`, whose docstring carried the open split.*
  Both seats refused the C0 range at *storage* already, each citing a §1.4 sentence that did not
  exist. The only visible disagreement was at **admission**, where go refused and we admitted —
  and it was visible because the docstring said *"one divergence, deliberate, and recorded
  rather than quietly reconciled"* instead of matching go. Arch ruled **against our reading**.
  ⭐ **That is the good outcome.** Cost of having held it: one probe row. Cost of having
  silently matched go: an unwritten rule three builds shared, with the real §1.4 still saying
  *"all other UTF-8 characters are valid"* — which is the state that had already persisted for
  months precisely because nobody's disagreement was legible.
  ⚠ **Losing a ruling you recorded is cheaper than winning one you never filed.** The deciding
  argument was not ours and not go's: it was *paths cross peers, so the path set must be one
  set* — a peer caches another's subtree under the other's id, so if one peer stores a path
  another refuses, the subtree does not replicate and the break appears only at the seam.


- ⭐⭐⭐ **DRIVE A SIBLING'S CODE TABLE IN FULL AT YOUR OWN SEAT. PORTING THEIR FIX LIST
  IMPORTS THEIR BLIND SPOT.**
  *2026-10-16, carried-request DRAFT 6 §3 / DRAFT 7 §3's hash-format rows. Enforcement point:
  `tests/integration/test_closed_wrapper_and_the_name_draft7.py` parametrizes the whole
  table, including the `included`-**key** member no cohort row drives.*
  One code table, three implementations, **three different members wrong, and no seat's fix
  list predicted another's**:
  | seat | the member it had wrong |
  |---|---|
  | go | a non-minimal format varint read as a one-byte code → `unsupported_content_hash_format` where the value is not a hash at all |
  | rust | an unsupported format flattened into `invalid_request` at the entity |
  | **py** | an unsupported format on the **`included` key** → `hash_mismatch` |
  go's packet told us *"check you read the varint before you look the code up"* — we had, since
  `Y-2`, so the hint found nothing here. `entity-core-rust` drove the **whole table** instead
  of taking go's list, found the complement of go's defect, and in writing it up named the
  member that found ours.
  ⚠ **And no row in the cohort can see our member**: go's check varies the root's
  `content_hash`, and nothing varies an `included` key's format. **A sibling's hint finds a
  sibling's class of defect.** The table is the unit of work, not the diff.
  ⭐ **The reciprocal is the reporting rule**: when you fix a table, publish the *table* you
  drove and not the *rows you changed*. go published its two changes; the third member was
  nobody's until rust enumerated.

- ⭐⭐ **A WRONG *REASON* PROPAGATES FURTHER THAN A WRONG *RULE*, BECAUSE A RULE GETS BUILT AND
  MEASURED AND A REASON ONLY GETS QUOTED.**
  *2026-10-16, F122 — arch's stated reason for the empty-`included` rule. `entity-core-rust`'s
  `ROUTING-2026-10-16-a` §5 is where this is named; collected here because the mechanism is
  general and the next instance will not be about `included`.*
  §12d justified *"`included` is present only when it has entries"* with *"no request meets it
  honestly, since every request carries its author's signature in `included`."* **False** —
  `renew`, `ping` and an unauthored read have no author, and all three implementations send
  all three. keystone found it; go widened it from `renew` to the whole class; this implementation
  confirmed it at a reference implementation.
  **The rule survived its own false premise intact**, because the sound reason was available
  and better: *one value, one encoding* — ECF's own principle applied to the wrapper, which
  holds whether or not any honest request carries an `included` map.
  ⛔ **rust had copied the false reason into three places** — a decoder comment, a gate row and
  a packet draft — and caught it by reading **py's** tree rather than their own. ⭐ **And go's
  relay had it RIGHT while the ruling it relayed had it wrong**, so the relay was the better
  source than its source.
  **The habit: a ruling's *because* clause gets the same check as its *MUST*.** A `MUST` is
  tested by a row; a *because* is tested by nobody, and it is the half that gets quoted into
  the next three documents.

- ⭐⭐ **BUILD THE RULING, FILE THE COST — AND IF A SECOND SEAT FILES THE SAME COST
  INDEPENDENTLY, SAY SO, BECAUSE THAT IS THE ARGUMENT.**
  *2026-10-16, `SA-PY-96` and rust's `-16-a` §7 on the closed wrapper. Enforcement point:
  none as a check — this is a posture for a filing that does not dispute its ruling.*
  DRAFT 7 closes the frame's wrapper, and §12d answers the open-typing objection correctly
  (§2.10 governs `data`, *because the hash covers it*; the wrapper is covered by nothing). We
  concurred, built it, and filed the cost the ruling's own table does not price: the check runs
  **before establishment**, so a wrapper field can never be negotiated and its failure mode at
  an unupgraded peer is an unnameable `400` — a timeout with no code anywhere.
  ⭐ **rust reached the same conclusion from the same text with neither seat having read the
  other**, and stated the mechanism more sharply: the new field enters the **name**, so a
  pre-revision peer computes a different name and *both sides answer and neither accepts*. So
  *emit first, enforce second* — the transition pattern that same proposal relies on for §3a,
  K-1 and K-2 — is unavailable for the wrapper.
  **Two independent derivations of a cost is a different artifact from one seat's objection**,
  and it is worth a sentence in the packet: it moves the filing from *a preference we hold* to
  *a property of the ruling*. ⚠ **And a filing that disputes nothing still needs its ask to be
  answerable** — ours offers a fifth alternative (put the unmodelled wrapper keys in the name)
  precisely so arch has something to accept or refute rather than a concern to note.

- ⚠ **`docs/STATUS.md` IS DECLARED `[[doc]]` AND PUBLISHES, AND IT CARRIES ~118 INTERNAL
  SHA CITATIONS — WHICH IS ~118 CITATIONS THAT RESOLVE TO NOTHING FOR A PUBLIC READER.**
  *Found 2026-10-12 while adding a revision-11-14 entry. Enforcement point that EXISTS and is
  not being run: `python3 <arch-tools>/spec-tool/cli.py pins --root .`, which `AGENTS-STANDARD`
  says to run **before a release cut and after adding any commit citation to a canonical
  doc**.*
  [ADR-0012] Am. 1: published commits are authored fresh at the release boundary ([ADR-0027]),
  so public `master` is a different history from `dev` and **an internal SHA in a published
  document resolves to nothing**. A canonical doc cites by content, a release tag, or a
  content digest.
  `CANONICAL-DOCS.toml` declares `docs/STATUS.md` as a `[[doc]]` with a title and a blurb —
  deliberately, because *"it is how a repo says publicly what it is working on"* — and the
  rolling log has been written for the next session, in the `docs/status/` register, the whole
  time. The comment above the declaration is explicit that the PATH is what separates internal
  from published here, and the file still reads like an internal one.
  **This is not a drive-by fix (118 citations is release-cut work, and the tool is the gate),
  but do not ADD to it:** a new section in `docs/STATUS.md` cites the gate by *what it is* —
  *"the Go implementation's `validate-complete.sh` at its revision-14 check set"* — and never
  by `4467dab`. The internal SHAs belong in `docs/outbox/` and `docs/status/TRACKER-*`, which
  are declared `internal = true` and where they are the right citation.
  ⚠ **And "internal" is set by the DECLARATION, not by the directory's name** — which is the
  trap this instance is an example of, in the direction nobody checks: a file that *feels*
  internal because of what it contains, declared public because of what it is for.

- ⭐⭐⭐ **THREE SEATS CONVERGING ON AN UNRULED READING IS NOT EVIDENCE THE READING SURVIVES —
  IT IS THREE SEATS WITH THE SAME GAP IN THE TEXT.**
  *2026-10-10 → 2026-10-12, the conformance-handler restriction. Enforcement point: none
  mechanical — this is a judgement about what to weigh, and the trigger is the words "all
  three seats built it the same way" appearing in a packet of ours.*
  All three of us built go's reading (c) of the seam rule plus the mint-side clause; rust found
  the hole in ours, we found the mixed arm for rust, go swept four more doors in its own tree,
  and every seat measured green. **Revision 11 withdrew the entire restriction the next
  morning** (protocol `42ee763`) — *"a token grants what it grants"*, and §0.2 now forbids any
  rule that decides by who a party is. Nothing about the builds was wrong and all of it is
  gone, along with `system/validate/clock`, the discovery-dial seam, and a mint-side clause at
  `capability:request`.
  We wrote *"a cohort split on an unruled reading is worse than a cohort wrong together"* in
  our own packet and then stopped weighing the second half of our own sentence. go named the
  same defect in its process account: *"when all three seats agreed on a mechanism, nothing in
  go's process read that as a reason to look harder. **Agreement was treated as a signal it is
  not.**"*
  **What to do differently, concretely:** convergence is a reason to ship *and* a reason to
  put the ask at the top of the packet rather than in §5 — the thing that ends this is a
  sentence in the text, and three seats agreeing makes the ask *easier to defer*, not more
  settled. Say what the build costs if the reading is withdrawn, so the ruling has a price
  attached.

- ⭐⭐⭐ **A FINDING YOU ROUTE OUTWARD IS A FINDING ABOUT YOUR OWN TREE UNTIL YOU HAVE GREPPED
  FOR IT — AND EXTENDING SOMEONE ELSE'S FINDING WITH A NEW NOUN IS THE CASE THAT GETS MISSED.**
  *2026-10-10. Evidence: our `-08-b` GO-1 → rust's `-10-09-a` §3 → revision 10's A-41.
  Enforcement point: `capability/checking.py::granter_frame_peer_id` returns `None` instead of
  the local frame, pinned in `tests/unit/test_pr8_granter_aware_canonicalization.py`.*
  We answered go's GO-1 by **extending** it: *"add **capability** to the noun list"* — every
  consumer resolves a request's entities through the request's view, and a presented
  capability's **granter** is one of those entities because it decides the frame. rust grepped
  its tree, found both §5.5a framing sites doing
  `canonical_peer_id().unwrap_or_else(|| local_peer_id)` *"three lines under a comment
  forbidding exactly that"*, fixed it, and told us. **We did not grep ours.** The same shape
  sat in `granter_frame_peer_id` for two more revisions and left only when arch ruled it as
  A-41 — and our own comment there said all three fallbacks *"collapse to the correct
  self-issued frame"*, which is the same self-exculpating sentence rust's comment was three
  lines above.
  **The asymmetry is the lesson.** Reading a sibling's defect puts you in *their* frame: the
  question feels answered by the act of routing it. **Grep your own tree for the identifier in
  the same session you write the packet** — and especially when your contribution was to widen
  the rule, because the noun you added is the one nobody has checked anywhere.


- ⭐⭐⭐ **A FILING THAT PROPOSES A PATCH GETS THE PATCH EXAMINED — AND SOMETIMES THE ANSWER IS
  THAT THE MECHANISM GOES. THAT IS THE BEST OUTCOME, AND IT WILL NOT FEEL LIKE WINNING.**
  *2026-10-09/10, our `SA-PY-82` → revision 10's A-32. Nothing to enforce; this is how to
  read a ruling.*
  We filed a fail-open in revision 9's bounded revocation cache **and shipped a fix** —
  promote a cached record when the chain it names resolves. Arch's ruling: *"Upheld as a
  defect; the remedy differs."* The cache was **withdrawn**, our promotion deleted, and the
  reasoning was that promotion closes the window only after the first use. Two revisions
  earlier the same thing happened to the quota: four revisions of patches, then the mechanism
  went.
  ⚠ **The pattern across both: the seat that patched its half was us, and the question that
  ended it was "why does this exist at all".** We had already written that lesson down after
  the quota (*"three of our last five filings proposed the smallest edit; the one that
  mattered proposed deleting the thing"*) and then proposed the smallest edit again.
  **So: file the defect with its reproduction, and propose the edit — but ask the deletion
  question out loud in the packet.** One sentence — *"or is the mechanism itself the
  problem?"* — costs nothing and is the sentence that has twice turned out to be the answer.
  Our fix still earned the ruling: it was the thing arch had to examine to see that the tier
  was unsalvageable.


- ⭐⭐ **EVERY DECLARED DOC IN THIS REPO CITES COMMITS A PUBLIC READER CANNOT RESOLVE, 282 OF
  THEM, AND THE TOOL THAT SAYS SO EXITS 0 — SO NOTHING HAS EVER FORCED THE CHOICE.**
  *2026-10-07, measured with `python3 <arch-tools>/spec-tool/cli.py pins --root .`.
  No enforcement point yet, which is the finding.*
  `AGENTS-STANDARD.md` is unambiguous: *"In a canonical doc: cite by content, a **release
  tag**, or a **content digest**"*, because published `master` is authored fresh at the
  release boundary ([ADR-0027]) so **an internal SHA in a published document resolves to
  nothing.** Measured state: **26 declared docs, 284 short-SHA citations, 282 unreachable by a
  reader of `master`** — `docs/STATUS.md` alone carries 109, and seven of the nine
  `docs/agents/memory/` files (all declared `[[doc]]`, i.e. **published**) carry the rest.
  **Two of them resolve in no repo at all**, which is a different and worse class: not
  *"unreachable from `master`"* but *"this value names nothing anywhere."*
  ⚠ **The reason it has persisted is that the tool is in reader mode**: *"reader mode — exits
  0. Run with `--gate` to enforce."* Nothing in `make check` runs it, so the standard is
  stated, the measurement is available, and the practice has gone the other way for 282
  citations. **A rule with a measurement and no gate is the shape this repo keeps naming.**
  The choice is one of two, and it should be made deliberately rather than by accretion:
  **(a)** the memory files are internal and should be `[[living]] internal = true` — which
  `CANONICAL-DOCS.toml` explicitly offers for exactly this case (*"memory that is a straight
  move out of `AGENTS.md` carries finding ids, sibling paths and gate names: declare it
  internal"*) — leaving only `STATUS.md` to clean; or **(b)** they stay published and every
  citation becomes a content digest or a tag.
  **This entry does not fix it, and it adds to it**: the 2026-10-07 status block cites a
  commit range. Recorded rather than silently continued, because the alternative was to clean
  one block in a file with 109 and call the class closed.


- **A FILING is a claim about your own tree, and it is the claim in a filing nobody checks —
  because the filing is framed as not knowing the answer.** *Candidate, 2026-09-16 — caught
  pre-routing, cost nothing, which is why it is recorded.* SA-PY-66 was drafted asserting *"py
  implements the WIDER refusal (any depth)"* for §4.11 row (5a) vs ECF §6.3. Driven before
  routing: a **tag-55799-wrapped envelope** — the one tag real encoders emit by accident —
  decodes to a `CBORTag`, **which is not a dict**, so the non-map arm fired **first** and
  answered `400 invalid_request`. py was on the **narrow** reading, not by choice but by the
  order of two adjacent checks, with no line anywhere stating a position.
  **The shape:** an SA's *"what we do in the meantime"* paragraph is written from the code you
  just wrote, at the moment you are most certain of it, and it is the paragraph arch quotes back
  as this implementation's data point. Same family as the `test_resolution_integrity_k1` docstring that
  routed a false claim to two seats — with a **filing** rather than a docstring as the carrier,
  and the routing not yet sent.
  **The check:** every sentence in a filing whose subject is *py* is a row you owe before the
  packet goes out, especially the reassuring one. Enforcement point:
  `test_included_ingress_census_dr5.py::
  test_a_tag_55799_WRAPPING_the_envelope_is_the_tag_row_not_the_framing_row`, plus its `\xf6`
  control pinning that an ordinary non-map payload still takes the framing code — the row the
  ordering fix could have broken.

- **Trace the value before you route the reading — the divergence you can see is rarely the one you
  read.** ***RATIFIED 2026-08-21*** *— A1 applied to a **sibling's** code, and the third instance of
  the SA-PY-9 shape. The first two cost the reviewing seat an argument; this one would have cost them
  a fix in the wrong function.*
  Building v3.24 I read two departures in `entity-core-go`: `builtinConcat` answering `type_mismatch`
  for an error-valued sub-collection, and `builtinAssoc` resolving args positionally against §8.2's
  canonical-order `[MUST]`. Both readings were correct about the source. **Driven on the wire against
  a live go peer, they collapsed into one defect with three call sites and one unmeasurable claim:**
  `resolveCollection` (`ext/compute/builtins.go`) evaluates the `collection` arg with `Evaluate`
  where `evalOperand` is required, so a consumed operand that is an error-as-value gets a **shape**
  verdict instead of propagating — at `concat`, at `assoc`, **and** at `group-by`, the third of which
  neither reading predicted. And the ordering claim is **not separable on the wire at all**, because
  the collection defect answers first and masks it.
  **Three things to carry:**
  1. **A source reading gives you the site; only a trace gives you the extent.** Two of the three
     call sites came from running it, not from reading it. Had we filed the reading, go fixes
     `builtinConcat`, both other sites stay open, and the report reads as closed.
  2. **A blocked claim is `skip` with a written retirement condition, never `xfail`.** An `xfail`
     here flips to XPASS the day the *other* bug is fixed and gets read as this claim confirming —
     a false green manufactured by the harness. Same law as the deferral rule (a deferral without a
     retirement condition is an omission with better prose), with a *test* as the subject.
  3. **Point the probe at your own peer too, in the same run.** Six rows, three of which fail on go,
     **all six passing against py** is what makes the report a measurement rather than an assertion;
     without the py leg it is *"our reading of the spec disagrees with your code."*
  **What could not settle it, and this is the tell:** go's compute corpus cross-blesses **352/352
  byte-identical** go↔py. Neither configuration is in it — the *"two readings that agree everywhere
  your fixtures live"* law, arriving as a **corpus** that agrees everywhere. A locked cross-bless is
  evidence about the vectors it contains and nothing else, and it is the most convincing green there
  is. Enforcement point: `tests/interop/test_go_peer_compute_v324.py` — three divergence rows, three
  discriminating controls (including one that localizes the defect to a single helper by showing
  `index` handled correctly), and the skipped ordering row carrying its own un-skip condition.
  **It is opt-in via `ENTITY_GO_PEER=host:port` with no default, and that is a real weakness to state
  rather than a design flourish:** rows asserting a *sibling's* conformance must not put our gate on
  their release schedule, but the cost is a skip-on-absence check — the very thing the entry above
  says has never told you it passes. So the obligation moves from the suite to the calendar: **run it
  on every cohort catch-up against core-go and before replying to any routed compute item**, and
  record the result with the go commit attached, and route it, never as a green
  suite. The py-side half of each row *is* armed in the fast suite
  (`test_compute_v324_collection_primitives.py::TestV325FlowThrough`), so a regression on **our** side
  of the disagreement fails immediately; only the claim about theirs is on the calendar.

- **A one-word disposition column is where a two-reading word loses its second reading — open the
  ruling, not the packet that tabulates it.** *Candidate, 2026-08-21 — the "hearsay" law with the
  **ruling itself** as the subject, where the previous three instances had our code, our filing
  record, and our version.*
  Arch's C-8 (`172589e`) ruled `map`/`filter`/`fold`'s closure-result positions. `entity-core-go`
  relayed it as a three-row table with a disposition column: `map` *contain* · `filter`
  *short-circuit* · `fold` **propagate** — a faithful transcription of arch's own heading word. Arch's
  next sentence is what that word meant: *"`fold` binds it into the next closure invocation and never
  reads it, **so a closure that ignores its accumulator recovers**,"* and D2 puts *"`fold`'s final
  accumulator"* in the contained set of five. go implemented `propagate` as **abort**. Both readings
  are ordinary English for the word; only one survives the paragraph under it, and **the table is the
  artifact everyone downstream implements from.**
  **The compression happened three times and each step was individually reasonable**, which is why
  nothing looked wrong:
  1. *The ruling* used a word with two readings for the position it separately flagged as *"the
     widest blast radius if wrong — the only one where the alternative reading produces a different
     **value**, not merely a different cost."*
  2. *The report* rendered it as a table cell, dropping the sentence that disambiguated it.
  3. *The vector* was seeded at the **position** rather than at the **discriminator**: CV-8c is
     `fold(λacc x.E, 0, [1])`, one element with the closure *returning* the error — contain and
     short-circuit give the same answer, so it locks under either reading. Arch's own conformance
     table names CV-8**d** instead (*a closure that **ignores** its accumulator*), *"deliberately the
     shape where contain and short-circuit produce different values"* — and the report's vector set
     did not include it.
  **The proof is first-hand and it is the part to keep: the 358-vector corpus cross-blessed
  byte-identical go↔py at the same commits where the two peers answer differently on four measured
  rows.** Not "a corpus could miss this" — *this* corpus, LOCKED, on the day. The enclosing law
  (*two readings that agree everywhere your fixtures live are one reading*) is long ratified; what is
  new is that **the fixture set was authored by the seat that had just been told which shape
  discriminates**, and still landed the other one.
  **The three checks, in the order they are cheap:**
  1. **When a routed report tabulates a ruling, open the ruling and read the sentence each cell
     compresses.** One `git show` in the sibling's tree. The disposition column is exactly where a
     word like *propagate* / *pass through* / *flow* loses the half that decides behaviour.
  2. **When you seed a vector for a ruled position, write the configuration in which the two
     readings answer differently — and if you cannot, say the vector is a control.** A vector at the
     position is not a vector at the discriminator, and the corpus cannot tell you which one you
     seeded.
  3. **A carve-out added to fix an asymmetry goes at the join, not on one arm.** go closed the
     provenance asymmetry in `map` and then re-opened it three codes wide by putting
     `isEvalLimitCode` on the minted arm only — so a stored `compute/error{code:"budget_exhausted"}`
     is contained there and propagated here. Same defect, same function, same commit that fixed it.
  Enforcement points: `tests/integration/test_compute_v327_closure_result_positions.py`
  (`TestFoldContainsTheAccumulator` — the CV-8d row, plus the CV-8c shape kept and **labelled as the
  non-discriminator** so nobody reintroduces it as coverage) and
  `tests/interop/test_go_peer_compute_v324.py::TestC8ClosureResultPositions`, whose two agreeing
  controls are what make the two divergent rows attributable.
  *Second instance of the deferral rule's forward half, recorded because it is still rare:* the §8.2
  arg-order row carried a written retirement condition in its `skip` reason, go discharged it at
  `ded9ea0`, and the row was armed and measured the same session — `coll_error` vs `idx_error`,
  confirmed. An `xfail` would have flipped to XPASS at `ded9ea0` and read as the claim confirming,
  which it was not.

- **Winning the conclusion is not winning the argument, and the corpus records which one you
  sent.** *Candidate, 2026-08-19 — SA-PY-21 Q1.* We implemented chain-scoped, then routed the
  strongest argument we could find *against our own reading*: a broad row naming `did-web` with no
  such chain entry **arms silently** when an operator later adds the backend. Arch ruled
  kind-scoped — our conclusion — and **recorded our argument as explicitly not the justification**:
  the harm we described is closed under *either* reading, because the paragraph one line up binds
  the configuration **as a whole**, so adding that chain entry is itself a write the check
  evaluates. The ruling rests on monotonicity instead (a distribution cannot be held to a property
  that depends on what a downstream operator adds later).
  **The check when you argue a harm — including, especially, against yourself:** name the state in
  which the harm is reachable, then read the *rest of the section* for a rule that already refuses
  that state. A hole that another MUST already plugs is not evidence for anything, and it costs
  the reviewing seat a real argument to write the refutation. Being right about the answer makes
  this easier to miss, not harder: nobody re-reads the reasoning behind a conclusion that landed.

- **"They read the spec differently" is the flattering hypothesis, and it needs the same
  evidence as any other.** *2026-08-18 — arch's SA-PY-9 ruling correcting us.* We routed the
  in-process resource gap to core-go as *"three implementations have silently split on the
  reading"* and asked arch to resolve an ambiguity. **§5.2 had no such axis**: its condition
  is `resource_target is not null` — a test on the **field**, not on the door. There was
  nothing to split on, and core-go's code computes `childResource`, installs it on the child
  context, and hands the check a literal that omits it *thirty lines earlier* — a **dropped
  field**, a materially stronger finding than the one we sent. **Before attributing a
  divergence to a reading, name the sentence that carries the axis.** If you cannot quote it,
  the disagreement is a defect in someone's code — possibly ours — and framing it as
  interpretation is a courtesy that costs the other seat an accurate report.

- **"The spec conflicts with itself" is the flattering hypothesis for a regression you just
  caused, and a real measurement will support it all the way to the filing.** ***RATIFIED
  2026-09-09*** *— the "'they read the spec differently' is the flattering hypothesis" law with a
  **conflict between two documents** as the subject instead of a sibling's code, and the first
  instance where the wrong diagnosis was written up, implemented, tested, committed, and
  withdrawn in one session.*
  Landing 0.8.2.17's outbound check took `convergence.rexec_delivered` FAIL against a
  **4359-green** tree. Traced to: §1.4 gives two authority arms (ambient / target-minted) and
  `EXTENSION-CONTINUATION` §4.2 case 3 authorizes a cross-peer advance with a capability
  *"authored by this host peer"* — **neither arm**. Filed as SA-PY-45, a **fold blocker**: PD-2 as
  written refuses every cross-peer continuation advance in the cohort. Implemented a named,
  retirement-conditioned hold on Dimension 4. All of it good procedure, and **the diagnosis was
  our own defect wearing a spec conflict's clothes.**
  **What refuted it: reading the sibling's FIXTURE, not either document.** `rexec_setup` mints
  `CreateChainedCapGrantedTo(b.CapEntity(), …, a.RemotePeerIdentityHash())` — the credential is
  `B (target) -> installer -> us`. Its **leaf** granter is the installer; its **root** is the
  target. §1.4's *"the capability's `granter` resolves to the target peer's identity"* read as the
  **leaf's** granter — the reading a careful implementer reaches first, and the one we shipped —
  refuses it. Read as the **chain's root** it is ordinary presented authority, there is no third
  case, and the hold had nothing to cover.
  **Where the wrong premise came from, and this is the part to carry: our own code comment.**
  `continuation.py` says the dispatch capability is *"authored by this host peer"*, paraphrasing
  §4.2 case 3. That sentence is true of one field and false as a description of the chain, and it
  was the entire evidence for a filing about the **corpus**. **A comment that paraphrases a spec
  is not evidence about the spec, and it is the last thing anyone re-reads** — it sits in the file
  you are already editing, in your own repo, written by someone who had read the section.
  **Why this branch is expensive in the same asymmetric way CE-1's was.** *"Two documents
  conflict"* terminates in a filing, a hold, a fold blocker and three seats' attention. *"We
  misread a sentence"* terminates in deleting six lines. The cheap branch has to be checked
  first, and *"I have a real measurement"* is not evidence for the expensive one — the measurement
  was real in both worlds.
  **The two checks, in order:**
  1. **When you are about to claim two documents conflict, drive the configuration the second one
     actually produces** — from the fixture or the sibling's constructor, never from its prose and
     never from your own paraphrase of its prose. One `grep` in the harness that failed.
  2. **Before filing a conflict, re-read your own sentence for a word that admits two readings**
     and ask which one your code took. Here it was `granter`: leaf or root. A one-word ambiguity
     in a ruling is indistinguishable from a gap in the corpus until you name it.
  **What survives:** the *measurement* (PD-2 breaks cross-peer continuation under the leaf
  reading) and the *ask* — §1.4 should say **"the chain's root granter"**, because go and rust
  will each reach this fork independently and the leaf reading is the one the sentence suggests.
  That is now SA-PY-42(c), a one-clause request rather than a fold blocker. Enforcement point:
  `test_outbound_sub_dispatch_authorization_pd2.py::TestThePresentedArm::
  test_a_capability_the_target_ROOTED_but_delegated_IS_presented_authority`, which asserted the
  **opposite** for one commit and carries the measured numbers (`1637 -> 1617`, convergence 30/30
  under the control) in its docstring.
  **And a corollary about holds, since one was built and removed here:** a hold is the right
  move when a ruling and a shipped behaviour genuinely collide, and it must be *named,
  single-dimension, retirement-conditioned, and paired with a teeth row proving the other
  dimensions still bind* — without that row a hold is indistinguishable from a bypass. But
  **build the hold last**, after the cheap branch is excluded, because a hold is a change to an
  authorization path and it made this defect *harder* to see: it explained why the check still
  failed as "the hold does not cover this shape" rather than "the reading is wrong".

- **A DRAFT ruling is a thing to build, not a thing to wait on — the fold ratifies what the
  seats built.** ***RATIFIED 2026-09-04*** *— second instance, a different shape, a different
  seat, and the same source sentence, which is what makes it structural rather than a habit.*
  `entity-core-go` classified a whole board of items as *"prepare-then-land, gated on an arch
  spec-fold"*, traced the idea to `AGENTS-STANDARD`'s *"implement against the landed spec, not
  in-flight proposals"* — **the same line we cited when we held** — and had the operator strike
  it. Two seats, three days apart, reached the identical wrong posture from one sentence in the
  file that is injected into every repo. **A leak in the shared standard does not present as a
  shared mistake; it presents as two independent seats each being cautious**, and neither one
  can see the other's reasoning to notice the common cause.
  **The half that is still open here, and it is a real hazard rather than a footnote.** go fixed
  the sentence **in their working copy**. `AGENTS-STANDARD.md` opens with *"This file is
  identical in every entity-core repo… Do not edit it in your repo"* — so their copy and ours
  now differ, and **nothing anywhere checks that the identical-everywhere file is identical**.
  This repo's copy still reads *"implement against the landed spec, not in-flight proposals"*,
  which by that file's own precedence rule (*"this file wins on ecosystem conventions"*)
  outranks the entry you are reading. Our behaviour is right because this charter is what a
  session actually reads first; that is luck, not a mechanism. **Until the meta sync lands,
  treat this entry as the operative rule and expect the shared file to disagree with it** — and
  do not fix it here, because a second local edit to an injected file is how "identical" becomes
  unrecoverable rather than merely stale.
  *(Original entry, 2026-09-01 — the first instance:)* Arch ruled §4.7 row 10 in
  `PROPOSAL-CONNECT-SURFACE-RECONCILIATION` (FM-2), whose
  §7 reads *"No seat implements ahead of the fold."* We held on that sentence plus
  `AGENTS-STANDARD`'s *"implement against the landed spec, not in-flight proposals"*, and
  reported the resulting gate FAIL red. **go and rust had both already built it.** The cohort's
  actual working order is: **build the ruling, report what building it finds, let the fold
  ratify** — and the feedback from three seats building it is *the input the fold wants*. A seat
  that waits contributes nothing to the ruling and holds the cohort at two-of-three.
  **The distinction that survives, and it is the only one:** `AGENTS-STANDARD`'s rule is about
  *inventing* wire semantics — do not implement a proposal **nobody has ruled on**, and do not
  invent one yourself. It is not about a ruling arch has derived and written down. **Ruled-but-
  not-folded is not the same as unruled**, and treating them the same is what turned a one-line
  change into a routed disagreement.
  **What still justifies a hold** — narrowly: you find something *in the building* that
  contradicts the ruling. That is a finding, and it goes back with the evidence. *"The document
  says DRAFT"* is not a finding.
  **And it changes what the gate means.** A sibling's wire check on a ruled-but-unfolded
  semantic is not *"discriminating on an unruled semantic"* — the standing rule is about
  **unruled**, and we cited it at a row arch had ruled. The check was correct and our FAIL was
  ours.

- **A cohort poll is ruling input, so a wrong answer moves a specification rather than failing a
  build — measure it, and then check whether your answer is a POSITION or an accident.**
  *Candidate, 2026-09-09 — F60/N-4, and both halves were wrong on the first pass.*
  `entity-core-go` polled the three seats: when a handler **is** registered, its operation **is**
  in the manifest, and **no body is bound to run**, what `code` do you emit? go spells it
  `no_handler_body`; the spec defines none; the question is whether an impl may mint one at all.
  **Half one — I answered from a source read and it was wrong.** The tree-walk resolver returns
  `None` when it can bind no implementation, which falls through to handler resolution, so: `404
  handler_not_found`. Measured: **`501 unsupported_operation`.** (The site's own log line says
  *"returning 501"* and returns `None`, so the comment was closer to the wire answer than my
  reading of the code was, for the wrong reason.)
  **Half two, and this is the part worth carrying.** The `501` is **not a decision about the
  bodyless handler**. Resolution falls through to the wildcard `*` handler a default peer
  registers, and *that* handler answers `501 unsupported_operation` because `ping` is not an
  operation **it** implements. Driven on a peer built without the `*` fallback, the identical
  input answers `404`. **So the code is a property of the deployment's handler table, not of the
  request** — and reporting it as py's answer, into a three-way comparison of spellings, would
  have contributed a number with no opinion behind it and let the ruling read it as one.
  **Why the standing laws do not cover this.** *"Verify with pytest, not inline scripts"* is about
  facts in our own tree; *"a routed report's claims about our repo are hearsay"* is about claims
  someone else makes. This is the inverse: **a claim WE make about ourselves, into someone else's
  ruling**, where the normal forcing function is absent in both directions — nothing fails if the
  answer is wrong, and nothing fails if the answer is meaningless.
  **The two checks, in order:**
  1. **Answer a poll with an assertion, not a paragraph.** A row that pins the measured pair is
     reproducible, survives a later refactor changing it, and costs one test.
  2. **Then ask whether a peer configured differently answers differently.** If yes, you have a
     coincidence of your handler table and you must say so — that fact is *more* useful to the
     ruling than the code is, because it says the row cannot be a conformance row until the
     code is pinned. Here it also supplied an argument *from the spec*: `501` asserts *this peer
     does not implement that operation* while the manifest in the tree says it does, and §6.6
     makes the tree the resolution surface — so a caller who reads then dispatches gets two
     contradicting answers. That is go's conclusion, reached from a different defect, which is
     worth more to arch than a third spelling.
  Enforcement point: `tests/integration/test_registered_handler_with_no_body.py` — the measured
  pair, and `test_the_answer_comes_from_the_wildcard_fallback_not_from_a_decision`, which builds
  a peer without the `*` handler and asserts the answer **changes**.

- **A filing posed as "which of these two readings" asserts that they are alternatives — check
  whether they are at different LAYERS before you make arch choose.** *Candidate, 2026-09-06 —
  SA-PY-41 ask 2, and the one ask of four that did not go either way we posed it.* We asked: is
  `put` a **wire-receipt** path (§1.8: validate the carried hash, never recompute) or an
  **authoring** path (§4.5a: the submitter chooses the format)? Both, and the corpus already said
  where: the peer's `system/tree:put` is receipt, the SDK's `put(path, type, data) → hash` is
  authoring, and they compose exactly — an SDK **cannot return a hash it did not compute**. The
  §4.5a half of the dichotomy was never an authoring *arm* at all; it governs which format an
  author uses and **presupposes** an author.
  **Why an either/or framing is worse than a bad answer:** it narrows the ruling's search space to
  the two branches you named, and both of ours were peer-side, so the whole SDK layer was outside
  the question. Arch went and looked anyway. Had it not, the ruling would have picked one of two
  wrong shapes and every seat would have implemented it.
  **The two checks, both cheap.** (1) When you cite two sections as opposed, **name the subject of
  each sentence** — ours were *a receiver* and *an author*, which is not a disagreement. (2) When
  an ambiguity is about **who does X**, enumerate the layers that could, including the ones above
  the wire: an SDK contract is normative here (`SDK-OPERATIONS`) and is the layer a peer-side
  reading structurally cannot see. *A dichotomy is a claim, and it is the claim in a filing that
  nobody checks, because the filing is framed as not knowing the answer.*

- **A cohort-consistency argument is only as good as the census behind it — and the generated
  family is the one a ground-up seat forgets it is in a cohort with.** ***RATIFIED 2026-09-04***
  *— second instance, and the missing seat was a **ground-up** one, which retires the comforting
  reading that the first instance was about keystone being invisible.*
  `entity-core-go`'s item-D ledger routes two 500 tokens to arch as cohort-consistency
  arguments: **bless** `storage_error` (*"a consistent, deliberate 14× convention"* for a
  durable tree-bind failure) and **keep** `backend_error`. The census behind both polled go and
  rust. Running the identical census here **splits the two recommendations apart**:
  `backend_error` and `remote_empty` are corroborated — one site each, in the subsystems go
  names, reached independently — while `storage_error` is ×1 here, and the same failure is
  spelled `io_error` ×7 in `local_files`, *the exact subsystem go spells `storage_error` ×4*,
  plus `bind_failed` in `identity`. **The token is not a cohort convention; it is a go
  convention**, and go's own warning (*"do NOT converge 2 of 14 — that manufactures the
  divergence"*) is measuring the wrong scope: the cross-**seat** divergence already exists, and
  nothing reports it because no probe reads a 500 code.
  **The reusable half, and it is what makes this different from a duplicate of the first
  instance:** a census of *your own tree* answers *"is this consistent here"*, and a
  consistency argument is a claim that it is consistent **everywhere**. Those are different
  sentences and one grep separates them. So when you recommend a **bless** — the branch where
  the spec ratifies what implementations already do — the evidence has to come from the seats
  that would be ratified, and *"14 sites"* is a count of one seat however large it gets.
  **And say which branch the recommendation actually is.** Blessing `storage_error` is a
  **convergence instruction to this implementation**, not the ratification of a shared practice. That is a
  perfectly good outcome; it is just the opposite of what the word *bless* implies, and the
  routing packet is where the difference has to be visible.
  Enforcement point: `tests/integration/test_undeclared_500_code_census.py` — a ledger of every
  undefined 500 spelling with its count, monotone in both directions, plus
  `TestTheTreeBindFamilyIsTheFindingGoCouldNotMake`, which fails if the family collapses so the
  packet's premise cannot go stale silently. *The gate corrected its author on its first run
  again (fourth instance): the `grep -E` census in the routing draft reported 36 sites and the
  AST walk found **40** — `invalid_blob` ×2 is split across lines. **A regex census of code
  emissions is a count of the token**, which is AP-21's own subject arriving inside the remedy
  for AP-21, exactly as SA-PY-37 did.*

  *(First instance, 2026-09-02 — SA-PY-31 ruled against the arm we shipped:)* §4.5 left the absent/empty `protocols` arm
  undefined; we picked reading 1 (unconstrained), **matching `entity-core-go` byte for byte**,
  and filed rather than settling — on the stated ground that *"a responder that refuses where
  its sibling accepts partitions the cohort, and inventing that out of a gap is the error this
  repo exists to find."* That reasoning is sound and the ruling went the other way, because
  **the cohort is not the ground-up seats**: keystone's generated `csharp` and `typescript`
  peers already **required** the field, so reading 1 would have made 46 peers non-conformant.
  We polled two of three families and called it the cohort.
  **And reading the third family first-hand — rather than through the relay that named it —
  found the second half.** The ruling's L16 cites those peers as *"already require the field
  and pass conformance."* Measured in `entity-core-keystone` (`ConnectHandler.cs:70`,
  `connect-handler.ts:80`, both `Ecf.require` → `EntityProtocolException(status=400)`):
  - **absent** → the exception is caught at the dispatcher's handler boundary and answered
    **`400 handler_error`** — a refusal, but not the ruled pair, and `handler_error` is in no
    §3.3 code set (their `request_error` / `internal_error` are the same class — SA-PY-33's
    shape at the conformance anchor).
  - **empty list** → passes `require`, fails the membership test, and answers **`400
    incompatible_protocol`** — **reading 3**, which 0.8.2.4 explicitly forecloses (*"row 1 is
    reserved for a non-empty set"*).
  So the peers the ruling cites as its evidence **do not implement the ruling**, on the arm the
  ruling names in its own sentence (*"no `protocols` field, **or an empty list**"*). The
  citation is right about the direction and wrong about the pair. **A ruling's justification is
  a claim about a peer, and it stays a claim when the peer is a third party's** — the standing
  law with the subject moved one seat over. Routed; `connect_absent_protocols` will FAIL against
  a keystone peer, and the tempting read of that FAIL is *"the check is wrong"*, because
  keystone is the conformance anchor.
  **Why the generated family is the one that gets dropped:** it has no `AGENTS.md`, files no
  SAs, routes nothing, and is invisible to the `git log`/`grep` sweep we run across
  `entity-core-{go,rust}` — the whole habit of *"read the source, not memory"* is pointed at the
  trees that talk back. It is nonetheless conformance-passing peers on the wire, and 46 of them.
  **This is the standing *"the conjunction of two readings bounds the disagreement, not the
  error"* law with a census as the subject** — both seats can be wrong in the same direction, and
  a cohort-consistency argument inherits that shared error *and dresses it as evidence*.
  **The check, and it is one grep in a tree we do not usually open:** before arguing "changing
  this partitions the cohort," grep `entity-core-keystone` for the field. If a generated peer
  already implements the arm you are declining to implement, your partition argument is
  backwards — **you are the partition.**
  **What this does NOT retract:** filing rather than inventing was still right, and our
  *argument* is what carried the ruling (arch adopted the remedy-selection reasoning verbatim).
  The defect was in the fallback, not the filing. Enforcement point:
  `test_connect_protocols_intersection_4_5.py::TestTheAbsentArmIsARuling`, whose retirement
  condition fired **as written** and which flipped rather than being deleted — the second
  recorded instance of a deferral's forward half executing, and the reason nobody had to
  re-litigate whether the arm was ever going to move.

- **SCAN THE COUNTERPART THAT IS BUILDING THE SAME THING YOU ARE, FIRST — a ruling can reach you
  through a tree that is neither its author's nor your relay's.** *Candidate, 2026-10-15.* We
  built carried-request DRAFT 3 whole, measured the gate, and **reported it done** — and the
  reading we had just built had been **withdrawn as F117 hours earlier**. The watermark protocol
  was satisfied: go's outbox scanned (go had not relayed DRAFT 4 yet), arch's scanned (arch
  addressed go and keystone, not us). **The only tree carrying the ruling was `entity-core-rust`'s**,
  in a packet addressed to us, because rust had hit the same row and gone looking.
  *"Receiving is a watermark, not a grep"* is satisfied by scanning every counterpart; this is
  the case that makes the **order** matter. **When two seats are building the same draft, the
  other builder's outbox is the highest-value scan of the round** — higher than the spec seat's,
  because a peer that just built the thing writes down what moved under it.
  ⭐ **The upside is the same fact from the other side**: rust's packet also answered a question
  of ours and asked one we could answer (arch's G-E-1, which they could not construct and we
  could), and corrected a sentence of go's about `request_id` generation. **A build report from
  the seat beside you is worth more than a ruling from the seat above you**, because it is the
  only document that says what the ruling cost.

- **REPORT A FILING THAT WAS SUPERSEDED BEFORE IT WAS SENT, as superseded — do not silently drop
  it.** *Candidate, 2026-10-15.* `SA-PY-93` argued that F114's *"if they arrived intact, that is
  the hash the author signed"* is false for the `non_canonical_ecf` member, and proposed sending
  that member to the id-only arm. **F117 ruled the opposite direction** (name the computed hash
  whatever the refusal is for), which forecloses the remedy and keeps the observation. Deleting
  the filing would have lost the observation; sending it as if open would have asked for a
  ruling that exists. **It goes out marked superseded, with the one clause that would still make
  the sentence true** (*"if they arrived intact **and canonically encoded**"*) and *"nothing
  waits on it"*. From the other side, a withdrawn filing and a forgotten one are
  indistinguishable — which is the same argument as the tracker's *"deliberately-not-sent"*
  section, one level down.

- ⭐⭐ **A RELAY PACKET CAN CITE A DRAFT THAT MOVED UNDER IT, AND THE RELAY IS THE PART THAT
  LOOKS AUTHORITATIVE.** *2026-10-29. Enforcement point: D12 — read the canonical text the
  packet cites, by its own path, before building what the packet says.*
  go's `ROUTING-2026-10-22-b` §2 says the WebSocket listener is *"MUST for this fold
  `[operator]`"*, names it *"the one real build item in this fold"*, and cites
  `PROPOSAL-POST-0.8.3.30-B` §3. **B is at DRAFT 3, dated one day after that packet, and
  DRAFT 3 demotes it to a SHOULD** — with a reason that is itself worth having: *"a MUST does
  not deliver what it was for. go's floor listener publishes `ws://`, and a browser on an
  `https` page refuses it as mixed content."* §6's row moved with it, from a floor row to a
  profile row *"for a peer that declares one"*. The transport floor is **TCP**.
  ⚠ **Nothing about the packet is wrong-looking.** It names its tip, cites a section, and the
  section exists. The only tell is the proposal's own `Status:` line, which costs one `sed`.
  **The rule: a packet's cite is a pointer, not a quotation.** Open it — especially when the
  packet's ask is *"build this, it is a MUST"*, because a demotion is exactly the change a
  relay is most likely to predate.
  ⭐ We built it anyway (the row exists in the oracle, the cost was a day) and routed the
  discrepancy. **Building a withdrawn MUST is cheap; believing one is not** — the cohort has
  already lost a round to converging on an unruled reading that was deleted the next morning.

- ⭐ **A DESIGN REVIEW THAT ONLY ATTACKS THE MECHANISM WILL REFINE A RULE THE LANDED TEXT ALREADY DECIDED AGAINST.**
  *2026-11-15, arch `ROUTING-2026-11-14-b` R-1/R-2, answered in py `ROUTING-2026-11-15-a`. Enforcement point: **none
  yet**. The candidate is a required table in every review packet: one row per rule the draft adds or deletes, with
  the landed sentence it replaces, or "none".*
  Our `-H` review (`-13-a`) did open landed §6.2 *Authorization on `revoke`*, and it said G-H-2 makes that sentence
  false. It never opened *Writing policy entries* or *Mints at a caller's request*, and it never asked whether `-H`'s
  mechanism was needed at all. Arch asked us to *"attack the design"*, and we did exactly that and nothing more.
  **Before attacking a mechanism, quote the landed sentence each of its rules replaces.** A rule with no landed
  sentence is an addition and has to argue for itself. A rule that replaces one is a reversal and has to say so.

- **WHEN YOU REPORT A BOUND, SAY WHAT IT COVERS AND WHERE IT STARTS, NOT ONLY ITS VALUE.** *2026-12-03, arch `-02-l`'s
  table: "py: 2 s declared; start point not reported". Enforcement point: the README's declared-bounds table, held to
  the constants by `tests/unit/test_readme_declares_session_bounds.py`.* We reported "the refused drain is 2 s", and
  that was true. Go then told arch "every seat already has the bound". Arch read our source and found that the 2 s
  covered only the drain, not the refusal's write or the `CLOSE`'s. A value without its span reads as the whole bound.
