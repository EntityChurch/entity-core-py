# SPEC-AMBIGUITIES

Gaps and contradictions found while implementing against the landed spec, logged here and
routed upstream rather than papered over locally (`AGENTS-STANDARD.md`, "Working across the
polyrepo"). **The spec is upstream; this repo implements it.** Each entry records what we
did in the meantime so the local behaviour is traceable to a decision rather than to a
guess.

Format: newest first. An entry stays until upstream rules, then records the ruling and the
commit that adopted it.

⭐ **`SA-PY-74`…`SA-PY-78` were all ruled on 2026-10-08 and all five are built**, which is
this file's highest adoption round. The pattern is worth naming: **four of the five proposed
the smallest edit that would close the gap** — type it `system/hash`, reach inside the value,
add `charged_to` to the records, type and locate the group — and each was adopted roughly as
proposed. `SA-PY-76` was taken as the *other* reading we offered, on the vacuity argument
rather than on preference. A filing that names a concrete edit gets ruled; one that only
names the gap waits.

⛔ **And on 2026-10-09 revision 9 ruled `SA-PY-79`, `SA-PY-80` and `SA-PY-81` — then deleted
the mechanism two of them were about.** `SA-PY-80` reported that *"a root bound by an act of
its operator"* admitted any delegated writer; arch's answer at revision 8 was to redefine
*chosen*, and at revision 9 to **withdraw the whole concept**, with the quota it existed to
charge. That is the most useful outcome a filing of ours has had, and the lesson is not about
the filing: **the hole was in a mechanism nobody had designed whole.** Four revisions each
closed the hole the previous one opened. The question worth asking earlier is not *"which act
makes a root operator-bound"* but *"why is there a set of chosen parties at all"* — and go
asked it (its F-6, *"is a quota the bound at all"*), while we patched our half of it twice.
**Three of our last five filings proposed the smallest edit; the one that mattered proposed
deleting the thing.**

---

## SA-PY-191 — COMPUTE §4.1 ceilings an entity-native handler's own reads by its serve bound; core §6.8 row 2 says its grant alone

**Status:** open. Found 2026-12-21 fixing go `-21-q` G-21q-1; routed in py `-21-e` (to arch and go; cc rust,
keystone). py now takes core's reading, which is go's.

**The text.** `EXTENSION-COMPUTE` §4.1, `compute/lookup/tree`: *"`check_caller_path("get", path, ctx.capability,
ctx.serve_bound, …)`"*, with *"`ctx.serve_bound` is the serve bound of the handler whose authority the evaluation
runs under — … the entity-native handler's own for entity-native dispatch"*; §10.1 repeats it as a MUST. Core §6.8's
table, row 2: a path the handler touches *"on its own behalf … the executing handler's own grant, and only that
`[MUST]`"*; and of hashes, *"For an access a handler makes on its own behalf (row 2), every *readable* in this rule
is judged under the executing handler's own grant."* On the entity-native road `ctx.capability` is the handler's
grant, so §4.1 reads its own reads as row 1 with the grant standing in for a principal.

**Where they differ.** Only where `max_scope` M is declared and is not a superset of grant G: §4.1 gives G ∩ M,
core gives G. go's row `entity_native.caller_behalf_ceiling_is_the_serve_bound` (arm 1: M does not cover the
handler's own program) needs core's reading. py applied §4.1 and was refused its own program,
`compute/error{not_found}`, once the first defect behind G-21q-1 was fixed.

**What we did.** `EvalContext._check_caller_path` skips the serve bound on the entity-native road (go:
`ServeBound` nil there, `CallerBehalfCeiling` only on a caller-behalf `compute/apply`). Pinned by
`tests/integration/test_c_row_70_caller_behalf_serve_bound_on_the_wire.py` arms 1 and 2.

**Proposed edit** (§4.1's comment): *"`ctx.serve_bound` is compute's serve bound for explicit eval and reactive.
On entity-native dispatch the evaluation is the handler's own act (core §6.8 row 2) and has no serve bound; the
handler's serve bound ceilings only a `compute/apply` under a capability the expression supplies (row 1)."*

---

## SA-PY-190 — per-file DRAFT 10 §18.3: a pick skips every path shaped like a kept copy, including a file a person kept

**Status:** ✅ **ruled** by per-file DRAFT 11 §19.2 (arch `-18-l`), as proposed: a pick does not apply a record or a
kept copy of a unit open in the ancestor or the picked version, a copy being the unit's only while it binds the frontier
entity its name was made from; every other path is applied. go built it first (`98ae147a`); **built** here in the commit
after `4178096` (`PfWalk.is_unit_copy`). The strict xfail is now an ordinary row, `TestPickAppliesAnEditedCopy`, with a
copy-shaped file that was never a copy and a live copy the picked change carries (not applied) beside it.
Found 2026-12-18 building §18.3; routed in py `-18-c` (to go and arch; cc rust).

**The text.** §18.3: *"A pick binds no record and writes no kept copy."* §4: *"a kept copy the person left is from
then on an ordinary file they wrote"*; §18.1: *"A copy a person edited is that person's write."*

**What the kernels do.** go's `pfPickRoot` (`ext/revision/perfile_pick.go`, go `34cd30ed`) skips every changed path for
which `keptCopyOwner` answers, which is a test of the name's shape. py's `pick_root` was built to match. So a change to a
kept file — a copy a person edited, now an ordinary file with no record beside it — is never picked, and the pick
answers `cherry_picked` as if it had been. Pinned as a strict xfail:
`TestPickOfAKeptFile` in `tests/unit/test_revision_perfile_rows.py`.

**Proposed edit** (§18.3): *"A pick binds no record and writes no kept copy: a path under `.conflicts/`, or a kept copy
of a unit open in the picked change's ancestor or in the picked version, is not applied. Any other path is, whatever
its name."* Until it is ruled, py keeps go's reading, so the two kernels answer alike.

---

## SA-PY-189 — per-file DRAFT 10 §18.3: "has written it since" is read as a state, in a draft about writes

**Status:** ✅ **ruled** by per-file DRAFT 11 §19.1 (arch `-18-l`): judged by value, as both kernels built it. No code
change; `TestPickJudgedByValue` pins the case (green before and after, since py never walked history).
Found 2026-12-18 building §18.3; routed in py `-18-c`.

**The text.** §18.3: *"A path needs the caller's decision when the pick would write it and either the local head has
written it since the picked change's ancestor, to an entity other than the one the pick would bind, or the local head
holds an open conflict there."*

**What the kernels do.** Both compare bindings: a decision is needed when the head's binding at `p` differs from the
ancestor's and from what the pick binds (go `pfPickRoot`, py `pick_root`). A head that wrote `p` and then wrote it back
to the ancestor's entity has, in this draft's own sense, written `p` since; both kernels apply the pick there with no
decision. This is the reading we would choose — it is what a three-way pick has always done — but the sentence says
*written*, and the rest of the draft decides by writes (§2.1), so a third kernel reading it literally would walk the
head's history for a write to `p`.

**Proposed edit:** *"…when the pick would write it and either the local head binds there an entity other than the
picked change's ancestor binds and the pick would bind, or the local head holds an open conflict there."*

---

## SA-PY-188 — per-file DRAFT 10: a pick that writes nothing still mints a version, which §18.2 rules out for a merge

**Status:** ✅ **ruled** by per-file DRAFT 11 §19.5 (arch `-18-l`), the first reading proposed: a pick that writes no
path mints nothing, leaves head where it is, and answers its applied word with no `version`. **Built** here in the commit
after `4178096` (`TestPickWritesNothing`); not yet at go or rust.
Found 2026-12-18 building §18.3; routed in py `-18-c`.

**The text.** §18.3: *"One act, one version (§4.4.4), or none."* §18.2, of an asked merge with nothing coming in: *"A
`target-wins` that minted a version there would be a write the caller did not ask for."*

**What the kernels do.** A pick whose every changed path the head already binds, or that `target-wins` decides at
every path it would change, writes nothing. go mints a version anyway (`pfPick` puts `{root: <the head's root>,
parents: [head]}` and moves head to it), and py does the same, answering `cherry_picked` or `reverted`. That is the
version §18.2 calls a write the caller did not ask for. No status word fits the alternative: `undecided` says something
is left to decide, and `already_in_sync` is a merge's.

**Proposed edit** (§18.3): *"A pick that would write nothing mints nothing and leaves head where it is. It answers
`cherry_picked` (or `reverted`) with no `version`."* Or rule that the empty version stands, and say why it differs from
§18.2's. py builds whichever is ruled; until then it matches go.

---

## SA-PY-187 — per-file DRAFT 9: what `resolve` reads and writes once the peer-local store is retired

**Status:** ✅ **ruled** by per-file DRAFT 10 §18.1 (arch `-18-i`): the reading proposed here, less one point — a kept
copy is the unit's only while it binds the frontier entity its name was made from, so `resolve` leaves an edited copy
bound (go's reading, G-18a-1). Built 2026-12-18; `rev_pf_resolve_edited_copy_stands` and `rev_pf_resolve_unit_only`
pass over the wire at go `973baa68`. Found 2026-12-18 building per-file DRAFT 9; routed in py `-18-a`.

**The text.** Per-file §4: *"`resolve` (§4.4.5) does one of these in one act"* (accept what is shown, take the other
one, edit and keep the copy). §6.1 retires the peer-local conflict store (`system/revision/{H}/conflicts/`), and §9.3
retires §9.5's `resolve` row that wrote it. Nothing says what `resolve` now reads to answer `404 no_conflict`, what it
unbinds besides `p`, or under whose authority, and no row drives it.

**Why it matters.** Measured 2026-12-18 at go `3a77f0b0`: go's per-file build kept the landed `resolve`, which still
reads the retired store its own merge no longer writes, and fails seven landed `resolve` rows; py's per-file build
reads the record the live tree transcribes and fails the two rows that plant a conflict at the retired store path
(`resolve_null_delete`, `resolve_null_path_unbound`). Two kernels, two readings, and the check set has no per-file arm
to choose between them.

**What we do meanwhile.** Under per-file, `resolve` reads the record the live tree holds at `{prefix}.conflicts/{p}`
(`404 no_conflict` where it holds none), admits `resolved` only where it is bound at `p` or at a kept copy of the
unit, binds `p` (or unbinds it), and unbinds the record and the unit's kept copies, in one act under the operation's
grant. The next version records the write, and its marker at `.conflicts/{p}` closes the conflict wherever it goes
(`_pf_resolve`; `TestResolve` in `tests/unit/test_revision_perfile_rows.py`).

**Proposed edit** (§4, at the fold): *"`resolve` reads the record the head binds at `.conflicts/{p}`, transcribed in
the live tree (§11.2), and answers `404 no_conflict` where there is none. It binds `p` to `resolved`, or unbinds it,
and unbinds the record and the unit's kept copies, each under the caller's capability (§9.5). The next version
records the write."* And a per-file arm for §4.4.5's rows.

---

## SA-PY-186 — REVISION 3.21 §11.2a: `REV-CRISS-CROSS` still asserts the smallest-hash base

**Status:** ✅ **ruled 2026-12-17: taken as proposed** (arch `-17-d` §2; FOLLOWING Am. 16 §28.3). Folds as 3.22 with the
first Am. 16 part that does. Found 2026-12-17 building 3.21; routed in py `-17-a` (to arch; cc go, rust).

**The text.** §11.2a's `REV-CRISS-CROSS`: *"a DAG with two maximal common ancestors: the same pair of heads merged at
each implementation gives one version hash; `find-ancestor` returns the smaller hash at both."* §3.3 and §4.4.10, as
3.21 lands them: on a criss-cross the base is a virtual base, and `find-ancestor` *"is the virtual base's name,
`{root, parents: sorted(M)}`"*. The fold record (FOLLOWING §27) says *"the smallest-hash row replaced"* for §11.2; the
§11.2a row was not.

**Why it matters.** A check set built from the row asserts the rule 3.21 retired, and a kernel that builds §3.3 fails
it. Read alone, the row is the R-3 rule.

**What we do meanwhile.** §3.3. `find-ancestor` answers the virtual base's name
(`TestRevVirtualBaseOrder`).

**Proposed edit.** *"… `find-ancestor` returns one hash at both, the virtual base's name (§3.3)."*

---

## SA-PY-185 — REVISION 3.21: does `checkout` overwrite an uncommitted change, or leave it as a live write?

**Status:** ✅ **ruled 2026-12-17: taken as proposed** (arch `-17-d` §2; FOLLOWING Am. 16 §28.3: checkout binds
conditionally and leaves a live write). Our `test_a_write_before_the_checkout_stands` is `REV-CHECKOUT-LEAVES-A-LIVE-WRITE`,
in go's check set at `6b611094`, passing at py. Found 2026-12-17 building `REV-CHECKOUT-LEAVES-A-LIVE-WRITE`; routed in
py `-17-a` (to arch; cc go, rust).

**The text.** §4.4.4 invariant (2) lists `checkout` among the head writers, and 3.21 adds: *"The check and the binding
are one step against every other write to that path: a write that lands after the check is not overwritten."*
FOLLOWING §25.2: *"`checkout` is in invariant (2)'s list of writers, so its bindings are already conditional under
3.20 … A checkout that binds unconditionally is a defect against the landed text."* §4.4.12, unchanged: its pseudocode
binds every differing path unconditionally, and *"**Uncommitted changes.** Checkout applies the target version's trie
regardless of whether the current state has been committed. If there are uncommitted changes … those changes are
overwritten. … MUST NOT refuse the checkout."*

**Why it matters.** A conditional bind reads `from`'s trie, so a live value that differs from it is left alone
whenever it landed: the edit made inside one path's read and write that §25.2 exists for, and equally an uncommitted
edit made a minute before the checkout. The two texts give opposite live trees for the second, and the rows test
only the first.

**What we do meanwhile.** As go does (`bindIfLiveHolds`, *"a live write, made before the checkout or inside one path's
read and write, stands"*): every checkout binding and force-removal is conditional against the committed head's trie.
Rows: `TestRevCheckoutLeavesALiveWrite` (both cases).

**Proposed edit.** §4.4.12's *Uncommitted changes* paragraph: *"A path whose live value differs from the committed
head's is a live write and is left as it is (§4.4.4 invariant (2)); the next version records it. The caller commits
first, or discards the change, to have checkout set that path."* And the pseudocode's two loops as
`conditional_bind(prefix + path, current_bindings.get(path), …)`.

---

## SA-PY-184 — REVISION 3.21 §4.4.6: a cross-link behind `since` by cover, that a returned version names as a parent

**Status:** ✅ **ruled 2026-12-17: both readings taken** (arch `-17-d` §2; FOLLOWING Am. 16 §28.1 *since excludes by
ancestry*, §28.2 *a version listed in `frontier` is served even behind `since`*). Both built at py (`537f625`;
`tests/unit/test_revision_am16_rows.py`). Found 2026-12-17 building `since` as a list; routed in py `-17-a` (to
arch; cc go, rust). **rust reached it independently the same day** (rust `-17-a` R-17a-1, the same case and the same
recommendation), so all three kernels read `since` by ancestry.

**The text.** §4.4.6: *"**Behind `since`** is every version at or behind some member (§3.4): a version is placed by the
content versions under it, never by its parents alone. The returned set is the versions reachable from the walk's start
and behind no member."* And `frontier`: *"The walk begins AT each listed version … and still stops at `since`."*
§4.4.8: *"`pull` repeats `fetch` with `frontier` set to the parents named by received versions that are neither
received nor in the local history"*, carrying the caller's `since` on every page.

**Why it matters.** A cross-link `X` can be behind a member by cover (every content version under it is an ancestor of
the member) while `X` itself is no ancestor of the member, and so not in the follower's history: `X` = {`A`, `B`}, the
follower holding `C`, a merge of `A` and `B` with another root. A version `Y` on top of `X` is not behind anything and
is returned. Its parent `X` is then neither received nor held, so the next page's `frontier` names it, and that page,
still under the same `since`, drops it again. The follower never receives a version its received history declares. Only
a deepen (no `since`) serves it, and only once a merge meets it as a boundary.

**What we do meanwhile.** As go does (`behindSince`): behind `since` is each member and every ancestor of one, so a
cross-link is served unless it is such an ancestor. A `pull` passes content versions (§4.4.8), which an ancestry walk
places exactly, so `REV-SINCE-IS-UNDER` holds (`TestRevSinceIsUnder`). The cost is at most the cross-links themselves.

**Proposed edit.** §4.4.6 *The walk*: *"A version is behind `since` when it is a member or an ancestor of one; a
cross-link is placed by the content versions under it (§3.4) only at the relationship. A `pull` names content versions
(§4.4.8), which this places exactly."* Or, keeping the cover reading: *"…and a `frontier` version is served even when it
is behind `since`."*

---

## SA-PY-183 — HOST-FILESYSTEM 0.5 §6.4: is an absence evidence against an entry this peer never saw on its disk?

**Status:** 🟡 **open; built as go reads it.** Found 2026-12-16 building the watcher (§6), routed in py `-16-a` (to
arch, go; cc rust).

**The text.** §6.4: *"An unbind needs positive evidence that the file is gone: an enumeration of the root the handler
actually obtained."* *"A rescan reconciles both ways: a completed rescan of a root of the recorded identity … unbinds a
file bound under the root and absent from the enumeration."* §5.6 adds one exception: a path whose pending write is
recorded, while the disk still holds what the entry recorded.

**Why it matters.** Read literally, *bound and absent* is enough. But an entry can be bound and absent without anything
being deleted. A delivery bound under a **read-only** root is never written to the disk (§5.2 returns before the
reverse write). So is one whose reverse write is in flight, or one waiting on bytes after a restart that lost its
pending entry. A rescan then reads that absence as a deletion and sends it to every replica: one peer's
configuration, or its timing, deletes another peer's file everywhere. §5.6's pending exception covers only the third
case, and only while the record holds.

**What we do meanwhile.** As go does (its `goneFromDisk`): an enumeration unbinds a path only where the entity bound
there is the one this peer saw on its own disk. It saw it there because the watcher bound it from the disk, a reverse
write landed it, or a `read`/`write` indexed it. The record of what was seen is in memory, so a scan at startup unbinds
nothing. Row: `test_a_rescan_never_unbinds_an_entry_this_peer_never_saw_on_its_disk`, red with the check removed.

**Proposed edit.** One sentence in §6.4, after *"positive evidence"*: *"An absence is evidence only against the entity
this peer saw on its own disk at that path; an entry bound there that never reached this disk (a read-only root, a
reverse write not landed) is not unbound by an enumeration."* Optionally a row beside HFS-14: *a read-only root's
rescan never unbinds a delivery bound under it.*

---

## SA-PY-182 — QUERY 1.13: what a peer that keeps no content-store index answers a query naming `scope: "content_store"`

**Status:** ✅ **ruled and built.** arch `-14-q` §3 (relayed by go `-14-h` §2): a peer that does not support
content-store queries answers an admitted one `501 unsupported_scope`, after admission — row `Q-P-12`, in QUERY 1.13's
error table. Built 2026-12-15 (`b150d3b`), with the admission arms of P-1, P-2, P-9, Q-P-4 and Q-P-10 reading admitted
as that 501. Found 2026-12-14 building the companion to core `-P` (QUERY 1.13), routed in py `-14-a` (to go, arch).

**The text.** QUERY 1.13 §1.1: `scope` is *"`"tree"` (default) or `"content_store"`… Any other value: 400
invalid_scope"*. §8: content-store index maintenance is MUST *"when the implementation supports `scope:
"content_store"` queries"*. Nothing says what a peer that does not support them answers.

**Why it matters.** py keeps no content-store index: its type index holds tree bindings only, so a content-store
query here has never returned a pathless entity. Under 1.13 the query names the scope, so the caller now asks for
something py cannot deliver, and py admits the ask (the entry's allowances admit it) and answers tree-bound results
only. The caller cannot tell *"no pathless entity of that type exists"* from *"this peer does not look"*. The
companion's rows `Q-P-4` and `Q-P-10` (*"pathless results returned"*) cannot be driven here at all.

**What we do meanwhile.** Admission and refusal exactly as §1.2 states them; the results are the tree-bound ones.

**Proposed edit.** One sentence in §5.4: *"A peer that does not support content-store queries answers a query naming
`scope: "content_store"` `501 unsupported_scope`, after admission."* Or make content-store support a MUST and say so.
py would adopt either; the first is a refusal a caller can act on.

## SA-PY-181 — `keep-both`'s `hex8`: the content hash's first four bytes, or its digest's

**Status:** ruled, as py reads it. Found 2026-12-11 reviewing REVISION DRAFT 2 (G-10o-2), routed in py `-11-c`. Arch
`-11-o` §1.2 (kept-version §3q.1): *"`hex8` is the first eight hex characters of the digest"*; landed §2.3 and §5.1
change at the fold. Built at py `9312843`; go and rust already did it.

**The text.** `EXTENSION-REVISION` §2.3, *KeepBoth path naming*: *"the first 8 hex characters of the second entity's
content hash"*; §5.1's pseudocode: `hash_prefix = hex(remote_hash)[0:8]`. Kept-version H-8 item 4: *"`hex8` is as
today"*.

**Why it matters.** A content hash is its format code then its digest, so read literally the eight characters start
with the format code: `00…` for every name under ECFv1-SHA-256. go (`remote.Digest[:4]`) and rust
(`second.digest()[0..4]`) take the digest. py took the format code, so the same pair of heads merged to two roots, and
the kept copy's name carried no information in its first two characters.

**What we do meanwhile.** The digest's first four bytes, as go and rust, with H-8's `{stem}.keep-both-{hex8}{ext}`.

**Proposed edit.** *"the first 8 hex characters of the second entity's content hash **digest** (its bytes after the
format code)"*, and `hex(digest(remote_hash))[0:8]` in the pseudocode.

## SA-PY-180 — undefined 404 codes this peer answers, beyond B-507's two

**Status:** open. Routed 2026-12-10 in py's `-10-a` (to go, arch). Found by the new 404 census (`tests/integration/test_undeclared_404_code_census.py`).

**The text.** Each operation's own section and Appendix A. None names these.

**Why it matters.** A code no spec defines is one a client cannot key on, and go's census found the same class at go.
py answers: `assignment_not_found` (ROLE `delegate`, §5.6 step 2 names no code), `continuation_not_found` (CONTINUATION
advance, a bound hash whose bytes are not held), `entity_missing` (core §6.3 `tree:get` of a binding whose bytes are
not held), `no_versions` (REVISION `fetch-entities` with no head; §4.4.19 spells the same condition `no_local_state` at
`fetch-diff`), `parent_not_found` (capability `delegate`; the spelling is REVISION's), `attestation_not_found` at
ATTESTATION `verify` (§6.4 defines no 404), and `not_found` at NETWORK's session lookup and the system handler's `get`.

**What we do meanwhile.** Unchanged, each held by the census's ledger so a new one is a check.

**Proposed edit.** Name a code at each site, or say which defined code it is. `no_versions` → `no_local_state` looks
like the obvious one.

## SA-PY-179 — INBOX §3.2: what entity `receive` answers

**Status:** open. Routed 2026-12-10 in py's `-10-a` (to go, arch).

**The text.** INBOX §3.1 declares `receive` with no output type; §3.2 answers `{status: 200}`. Core §3.3: a `200`
carries a `result` entity.

**Why it matters.** go answers `system/inbox/receive-result`, which no spec defines; py answered it too until this
round. Two peers keyed on an undefined type agree by accident.

**What we do meanwhile.** The same members, typed `primitive/any`, as CONTINUATION `advance` is; the manifest declares
no output type.

**Proposed edit.** One sentence in §3.2 naming the answer's type, and whether a carried admission's deposit (`202`,
§7.1) carries one.

## SA-PY-178 — CONTINUATION resume Am. 1 with `-N` rule 4: install judges one chain, the advance mints under another

**Status:** **ruled 2026-12-10, built** — arch `ROUTING-2026-12-10-d-entity-core-go-PY-S-FOUR-FOLD-READINGS-ARE-RULED-ORIGINAL-AUTHOR-IS-PER-PEER-ONE-PATH-COUNTS-THE-LEVELS-AND-INSTALL-JUDGES-THE-DISPATCH-CAPABILITY` §1, G-10d-R1 (CONTINUATION resume draft Am. 2 §10.2, INSTALL-CAVEAT-1): `install` with a `deliver_to` runs `-N` rule 4 for the `dispatch_capability`'s chain with the result `deliver_token` in the child's place, and refuses `403 capability_denied`, storing nothing. Built at `1da956d`.

**The text.** `-N` Am. 1 §10.5 rule 4 at the result `deliver_token`. At `install` the token is minted at the
installer's request, so rule 4 reads the installer's presented leaf. At an advance the installer's leaf is not kept, so
it reads the `dispatch_capability` (§3.6b, go's reading (e), which py shares).

**Why it matters.** A `dispatch_capability` carrying `no_delegation` passes `install`, and then every delivery is lost
(a lost marker, `capability_denied`). The caller learns nothing at the operation that could have refused it.

**What we do meanwhile.** Accept the gap.

**Proposed edit.** Either `install` also judges rule 4 against the `dispatch_capability`, or the continuation keeps the
installer's caveats.

## SA-PY-177 — CONTINUATION Am. 1 §9.3: "as the chain carries it" has no carrier across peers

**Status:** **ruled 2026-12-10, in py's reading** — arch `ROUTING-2026-12-10-d-entity-core-go-PY-S-FOUR-FOLD-READINGS-ARE-RULED-ORIGINAL-AUTHOR-IS-PER-PEER-ONE-PATH-COUNTS-THE-LEVELS-AND-INSTALL-JUDGES-THE-DISPATCH-CAPABILITY` §1 (CONTINUATION resume draft Am. 2 §10.1): `original_author` is per peer, the verified author of the chain's first request at this peer. Nothing moved.

**The text.** *"`original_author` is the author of the request that began the chain, as the chain carries it."*
`system/bounds` carries `chain_id` and `chain_depth`, and no author.

**Why it matters.** Within one peer the author can be remembered. On a peer the chain crosses into, the first author
seen is the previous host, because §3.6b makes the host the author of an advance's onward dispatch.

**What we do meanwhile.** Each peer records the first author it sees per `chain_id` (bounded), and `resume` seeds it
from the suspended entry.

**Proposed edit.** Say that `original_author` is per peer, or name the carrier (a `bounds` member).

## SA-PY-176 — `-M` Am. 2 §10.3: does the entity's own type's `extends` chain share the 64 with its members

**Status:** **ruled 2026-12-10, in py's reading** — arch `ROUTING-2026-12-10-d-entity-core-go-PY-S-FOUR-FOLD-READINGS-ARE-RULED-ORIGINAL-AUTHOR-IS-PER-PEER-ONE-PATH-COUNTS-THE-LEVELS-AND-INSTALL-JUDGES-THE-DISPATCH-CAPABILITY` §1 (`-M` Am. 4 §12, row VIOLATION-FIELD-9): one count along one path from the entity's own type, its own `extends` chain included. Nothing moved.

**The text.** *"A level is one step of resolution or descent: an `extends` link followed, or a `type_ref` followed
into a nested value."*

**Why it matters.** One count along one path (64 own links plus one nested record is 65, refused) and a separate 64
per walk answer the same input two ways, and §9.5's MUST is that two validators agree. Every VIOLATION-FIELD row's
outer type has no `extends`, so no row tells them apart.

**What we do meanwhile.** One count along one path from the entity's own type, as go does.

**Proposed edit.** *"counted along one path from the entity's own type"*, or a row whose own type has a chain.

## SA-PY-175 — `SDK-OPERATIONS` §12: a transport `503` has no class

**Status:** open. Routed 2026-12-10 in py's `-10-a` (to go, arch). Found checking the open-only SDK draft.

**The text.** §12.1 lists `503` only as *handler undeclared*. Core §6.12's `503 connection_broken` and `recv_timeout`
are the codes the open-only draft's S1 says a failed send answers, and S2 says `no_open_connection` is surfaced
*"distinctly from every failure"*.

**Why it matters.** The failures S1 produces surface as `HandlerUndeclared`, which says the opposite of what happened.

**What we do meanwhile.** `HandlerUndeclared`, status and code preserved.

**Proposed edit.** A §12 class for a transport refusal (`503` with core §6.12's codes).

## SA-PY-174 — the open-only SDK draft's row 4 cannot be driven through §4.1's `execute`

**Status:** open. Routed 2026-12-10 in py's `-10-a` (to go, arch).

**The text.** Draft §6 row 4 drives an open-only `execute` with `deliver_to`. `SDK-OPERATIONS` §4.1 is
`execute(target, operation, params?)`, with no `deliver_to`.

**Why it matters.** At py the clause is reachable only through a handler's own delivery, so the row as worded has no
SDK input.

**What we do meanwhile.** Row 4 pinned through the handler road.

**Proposed edit.** Add `deliver_to` to §4.1, or re-word the row to a handler-made delivery.

## SA-PY-173 — ROLE §5.5: a caller's chain that denies, against the cascade

**Status:** **drafted 2026-12-10, built** — arch `ROUTING-2026-12-10-s-entity-core-go-THE-BATCH-REPORTS-ARE-RULED-A-HOOKS-WRITE-FOR-A-PRINCIPAL-RUNS-ON-THAT-PRINCIPALS-STORED-AUTHORITY-A-ROLE-DEFINITION-MINTS-NOTHING-AND-THE-NEXT-BUILD` §6 G-10s-P2 (the ROLE draft R3, ROLE-CHAIN-DENY-1): a denying caveat on the caller's chain refuses the whole `define` before the definition is written. Built at `b7ea802`. Routed 2026-12-10 in py's `-10-a`; joined go's `-10-b` §3 item 2 (b) and (c).

**The text.** §5.5's skip-and-continue covers per-assignee RL2 failures. `-N` rule 4 makes `re-derive` and `define`'s
cascade a mint at the caller's request.

**Why it matters.** Wire-visible: `403` up front or `200` with `skipped_grantees`. Neither is in ROLE's text. Also
unsaid: what a negative or non-integer `metadata.ttl` is (§5.3 calls it *a duration*).

**What we do meanwhile.** go's reading: `re-derive` under a denying chain is `403 capability_denied` up front; `define`
writes the definition and its cascade skips every assignee, who keeps `T_old`. A `ttl` that is not a uint is ignored.

**Proposed edit.** State both in §5.5, and the `ttl` type in §5.3.

## SA-PY-172 — `-N` rule 2 after rule 4's clamp: `max_delegation_ttl: 0` at an extension mint

**Status:** **drafted 2026-12-10, held here** — arch `ROUTING-2026-12-10-s-entity-core-go-THE-BATCH-REPORTS-ARE-RULED-A-HOOKS-WRITE-FOR-A-PRINCIPAL-RUNS-ON-THAT-PRINCIPALS-STORED-AUTHORITY-A-ROLE-DEFINITION-MINTS-NOTHING-AND-THE-NEXT-BUILD` §6 G-10s-P2 (core `-N` Am. 3, row CAVEAT-MINT-10): the clamp does not exempt a mint from rule 2, so a leaf with `max_delegation_ttl: 0` is `403 capability_expired` and nothing is minted. Py already answered so; the row is `tests/integration/test_n_caveat_mint_rows.py::TestCaveatMint10` (`0812c30`). Routed 2026-12-10 in py's `-10-a`.

**The text.** Rule 2: a peer never stores a token whose `expires_at` is not after its `created_at`. Rule 4's clamp
under `max_delegation_ttl: 0` gives `expires_at == created_at`.

**Why it matters.** `register` refuses (`403 capability_expired`); IDENTITY's controller-cap mint and ROLE `assign`
mint the empty token. Three readings in one peer.

**What we do meanwhile.** As above.

**Proposed edit.** Say whether rule 2 binds after the clamp at a holder's mint, and whether it refuses or omits.

## SA-PY-171 — ROLE §5.6 `delegate` under `-N` rule 4

**Status:** **drafted 2026-12-10, built** — arch `ROUTING-2026-12-10-s-entity-core-go-THE-BATCH-REPORTS-ARE-RULED-A-HOOKS-WRITE-FOR-A-PRINCIPAL-RUNS-ON-THAT-PRINCIPALS-STORED-AUTHORITY-A-ROLE-DEFINITION-MINTS-NOTHING-AND-THE-NEXT-BUILD` §6 G-10s-P2 (the ROLE draft R2, CAVEAT-MINT-11): the leaf is the delegator's role-derived cap, and `delegate` judges the child as its child before writing anything (`403 capability_denied`, the lifetime clamped, the remaining depth carried). Built at `b7ea802`. Routed 2026-12-10 in py's `-10-a`.

**The text.** `delegate` checks the new cap is attenuated from the delegator's role cap. Role-derived caps now carry
`delegation_caveats` (rule 4).

**Why it matters.** `delegate` never reads those caveats, so it answers `200` and mints a child that chain verification
refuses at use. Which leaf rule 4 reads here, the caller's presented one or the role cap that is the §5.5 `parent`, is
unsaid.

**What we do meanwhile.** Neither is read. Not changed this round.

**Proposed edit.** Name the leaf, and refuse at `delegate`.

## SA-PY-170 — COMPUTE road draft Am. 1 §9.2: is `reached_readable` "read by this evaluation" or "bound where the principal may get"

**Status:** **ruled 2026-12-10, in py's reading** — arch `ROUTING-2026-12-10-d-entity-core-go-PY-S-FOUR-FOLD-READINGS-ARE-RULED-ORIGINAL-AUTHOR-IS-PER-PEER-ONE-PATH-COUNTS-THE-LEVELS-AND-INSTALL-JUDGES-THE-DISPATCH-CAPABILITY` §1 (COMPUTE road draft Am. 3 §11): a path this evaluation read by `compute/lookup/tree` under the frame's authority, or reachable from it by the structure that read returned; never a search. Nothing moved.

**The text.** §9.2: `admitted(h) = supplied or created_by_evaluation or reached_readable`. Landed §4.2: *"reached
through a tree path the principal may get"*.

**Why it matters.** Read as any gettable path, it is a search, which `-L` Am. 1 says admission never is. Read as a path
this evaluation read, a binding at a readable path the evaluation never touched is not admitted.

**What we do meanwhile.** A `kind: "entity"` binding is admitted only if this evaluation read it; a compute-typed
environment also loads through resolution tier 3. §9.5 says *"all: nothing for §9.2"*, so this may already be the
reading.

**Proposed edit.** Confirm, or say which.

## SA-PY-169 — `DOMAIN-LOCAL-FILES`: the landed root-mapping code is not the one any peer answers, and §3.5's read would write

**Status:** **ruled 2026-12-09, built** — arch `ROUTING-2026-12-09-n-entity-core-go-CONTENT-3-9-AND-TREE-4-19-ARE-FOLDED-CITE-THE-FOLDED-SECTIONS-THE-CONTENT-READINGS-ARE-RULED-AND-THE-SECURITY-BATCH-READINGS-COME-NEXT` G-09n-2 and §2: the landed spelling `root_mapping_not_found` stands, and go and py move (py at all five sites); serving binds nothing, which the read-through draft (now targeting LOCAL-FILES 1.7) says at its next amendment. py already bound nothing.

**The text.** v1.5 Appendix A names `404 root_mapping_not_found`, and the v1.6 draft's §3.5 pseudocode agrees. v1.6
§3.5 serves a file not yet indexed by calling §4.1's `index_file`, and §4.1's index binds the path.

**Why it matters.** go and py answer `no_root_mapping` at every `local/files` operation, so the landed spelling is the
one nobody emits. And read literally, a `get-request` is a write that replaces a caller's binding at the path, the
state CT-SCOPE's second arm probes.

**What we do meanwhile.** `no_root_mapping`, as py's other four operations answer. A `get-request` indexes on a miss
and binds nothing; go does the same.

**Proposed edit.** Appendix A: one spelling, whichever the cohort's two peers adopt. §3.5: *"index the file without
binding the path"*.

## SA-PY-168 — CONTENT v3.9: §4.3's inline threshold is justified by `MIN_CHUNK_SIZE`, which C2 removes

**Status:** **ruled 2026-12-09** — arch `ROUTING-2026-12-09-n-entity-core-go-CONTENT-3-9-AND-TREE-4-19-ARE-FOLDED-CITE-THE-FOLDED-SECTIONS-THE-CONTENT-READINGS-ARE-RULED-AND-THE-SECURITY-BATCH-READINGS-COME-NEXT` §2: `INLINE_THRESHOLD` is its own constant in the folded `EXTENSION-CONTENT` 3.9. py already stated it on its own; nothing moved.

**The text.** C2 §3 removes `MIN_CHUNK_SIZE` from §10.1. §4.3 justifies its 64 KiB inline threshold by it
(*"alignment with `MIN_CHUNK_SIZE` (§10.1) … the alignment is intentional"*), and the A7 history row says the same. C2's
changes do not touch §4.3.

**Why it matters.** The fold would leave a normative threshold resting on a constant that no longer exists.

**What we do meanwhile.** `INLINE_THRESHOLD = 65536`, stated on its own.

**Proposed edit.** §4.3 pins 64 KiB on its own terms and drops the alignment sentence.

## SA-PY-167 — core `-N`: the draft says two things about a handler grant's caveats, and three mints are unsaid

**Status:** **ruled 2026-12-09, built** — arch `ROUTING-2026-12-09-q-entity-core-go-THE-SECURITY-BATCH-READINGS-ARE-RULED-A-PEER-S-OWN-ACT-ENDS-AT-THE-ROOT-A-ROAD-SURVIVES-A-RECORD-AND-A-FOREIGN-DELIVER-TO-IS-400` §2, now `-N` Amendment 1 §10: §4 governs and §2 item 6 is amended (1); a handshake under a denying chain carries depth 0 (2, R-A1); `register` with an empty scope under a denying chain carries nothing (3); **the ttl clamp applies to IDENTITY controller caps** (4, A-64-1 (4)), and IDENTITY's *"the same terms"* is amended to mean the terms the caller sets, so a cap within its own bound is reused and never re-clamped. Item 4 moved here, reading *"within its own bound"* as go does: unmarked, unexpired, `expires_at` equal to the clamp at its own `created_at`.

**The text.** §2 item 6: the handler grant *"carries the restrictions in its `delegation_caveats`"*. §4's `register`
and the Requirement: it *"carries none of its own"* and is bounded through `minted_under`.

**Why it matters.** 1. The two sentences build different grants. 2. A handshake under a policy entry whose chain
denies a child is reachable (an entry with `grants: []`, which `configure` admits under any caveat), and the draft
neither refuses nor carries. 3. `register` with an empty scope under a denying chain: the pseudocode's `carried.ttl` is
undefined when `carried` is DENY. 4. Clamping an IDENTITY controller cap's lifetime against its mint time makes every
re-apply new bytes, which defeats §7.9 rule 4's reuse.

**What we do meanwhile.** 1. §4: no caveats of its own. 2. Depth 0, ttl clamp kept (go: the same). 3. No carry (go:
the same). 4. No ttl clamp on controller caps (go: the same); the depth is carried and compared on reuse.

**Proposed edit.** §2 item 6 follows §4. State 2 and 3 in §4.4 and `register`'s text; say whether §7.9's controller
caps are clamped.

## SA-PY-166 — CONTINUATION §2.4: whose `original_author` a suspension written at `advance` names

**Status:** **ruled 2026-12-09, built** — arch `ROUTING-2026-12-09-q-entity-core-go-THE-SECURITY-BATCH-READINGS-ARE-RULED-A-PEER-S-OWN-ACT-ENDS-AT-THE-ROOT-A-ROAD-SURVIVES-A-RECORD-AND-A-FOREIGN-DELIVER-TO-IS-400` §4, now CONTINUATION resume draft Am. 1 §9.3: `original_author` is the author of the request that began the chain, carried with it; every writer of a suspended entry writes every §2.4 member. Arch found py's reading right, **but py's code was not**: "the propagated author" is, from the second hop on, the host (§3.6b makes the host the author of an advance's onward dispatch), so a chain begun by X was suspended under this peer's identity. The test fixture dialed with the peer's own key and could not see it. Fixed (a per-peer record of each chain's first author, seeded again at `resume`). What carries the author across peers is unsaid: a new filing.

**The text.** §2.4: `original_author`, *"who initiated the chain"*, required.

**Why it matters.** A suspension the depth brake writes during an `advance` has two candidates: the advance's author
and the installer. Read on disk, rust writes neither `original_author` nor `suspended_at` there.

**What we do meanwhile.** The propagated author, else the session's identity, else this peer's.

**Proposed edit.** §2.4: name the identity for a suspension written mid-chain, and add a row.

## SA-PY-165 — CONTINUATION resume R4: a `deliver_to` that cannot be minted for has two codes in the cohort

**Status:** **ruled 2026-12-09 against py, built** — arch `ROUTING-2026-12-09-q-entity-core-go-THE-SECURITY-BATCH-READINGS-ARE-RULED-A-PEER-S-OWN-ACT-ENDS-AT-THE-ROOT-A-ROAD-SURVIVES-A-RECORD-AND-A-FOREIGN-DELIVER-TO-IS-400` §4, now CONTINUATION resume draft Am. 1 §9.1: `400 missing_deliver_token`, judged before anything is read, consumed or stored, at `resume` and at `install`. A foreign inbox is a property of the request, not of the caller's capability, so a caller holding `*` passed py's subset test. Moved; an install whose `deliver_to` sat in a foreign leaf's namespace had been answered `200` and stored.

**The text.** Resume DRAFT 1 R4: the `deliver_token` is minted from the resumer's presented capability before the
delete; *beyond it* is `403 scope_exceeds_authority`.

**Why it matters.** A `deliver_to` naming another peer's inbox cannot be minted for at all (§3.6a's premise). py
answers `403 scope_exceeds_authority`, reading it as a mint beyond what the host may sign; go answers
`400 missing_deliver_token`, the receiver's INBOX §2.3 code. One input, two codes.

**What we do meanwhile.** `403 scope_exceeds_authority`, before the delete.

**Proposed edit.** R4 names the code for *cannot mint*; py proposes `403 scope_exceeds_authority`, since the refusal is
the minting host's, not a receiver's.

## SA-PY-164 — COMPUTE road-and-memo R1: does a closure keep its road through `construct` and `field`

**Status:** **ruled 2026-12-09 in py's reading, and built further** — arch `ROUTING-2026-12-09-q-entity-core-go-THE-SECURITY-BATCH-READINGS-ARE-RULED-A-PEER-S-OWN-ACT-ENDS-AT-THE-ROOT-A-ROAD-SURVIVES-A-RECORD-AND-A-FOREIGN-DELIVER-TO-IS-400` §1, now COMPUTE road draft Am. 1 §9: the road is kept through `construct` and `field`, as through `let` and capture; and (R-C2) every captured binding is restored as bound, values included. CX-17 already held here. **CX-17b did not**: a closure in a record or array that a closure's environment captured came back as its stored encoding. Fixed.

**The text.** R1: *"the evaluator keeps each value's road through `let` and capture"*. `compute/construct` and
`compute/field` are not named.

**Why it matters.** A closure placed in a constructed record and pulled back out with `field` runs with authority at
py, which keeps the in-flight value, and with none at go, which strips the road in `construct`. No row reaches it.

**What we do meanwhile.** The road is kept: the record holds the in-flight value.

**Proposed edit.** Name `construct` as in flight (the road is kept) or as a crossing (it is dropped), and add a row.

## SA-PY-163 — `-C` Amendment 6 row 64: "the dispatching handler's grant" leaves out the capability it supplied

**Status:** **ruled 2026-12-09 in py's wording** — arch `ROUTING-2026-12-09-q-entity-core-go-THE-SECURITY-BATCH-READINGS-ARE-RULED-A-PEER-S-OWN-ACT-ENDS-AT-THE-ROOT-A-ROAD-SURVIVES-A-RECORD-AND-A-FOREIGN-DELIVER-TO-IS-400` §2 A-64-1 (2), now `-C` Amendment 7 §13: *"the capability the dispatching handler supplied, else its grant"*. py already did this; nothing moved.

**The text.** Row 64's proposed §6.2 sentence: a sub-dispatch's checks run under *"the dispatching handler's grant
(§5.2, state (b))"*. §5.2 (c): *"for which no explicit capability was supplied"*.

**Why it matters.** Read literally, a deputy that narrows a sub-dispatch by supplying a capability (compute's `apply`,
`resume`) has the narrowing widened back to its grant at the serving handler's checks.

**What we do meanwhile.** The authority is the capability the dispatching handler supplied, else its grant (go: the
same).

**Proposed edit.** *"the capability the dispatching handler supplied, else its grant"*.

## SA-PY-162 — CONTINUATION §3.7: `resume`'s `deliver_to` has no authority named, and core §3.3's `202` row says it carries a result

**Status:** **ruled 2026-12-09, built — a defect** — arch `ROUTING-2026-12-09-f-entity-core-go-entity-core-formalization-EVERY-READING-IS-RULED-FOUR-SECURITY-FIXES-ARE-DRAFTED-FOR-BUILD-AND-THE-NEXT-CUT-IS-L-AND-M` §2: `resume` mints the `deliver_token` from the resumer's presented capability before the delete; beyond it is `403 scope_exceeds_authority` (CONTINUATION resume DRAFT 1 R4). The mint moved before the delete here. What a `deliver_to` that cannot be minted for answers is SA-PY-165.

**The text.** §3.7: `if params.deliver_to != null: execute.deliver_to = params.deliver_to`. §2.6 gives
`resume-request` a `deliver_to` and no `deliver_token`. Core §3.2: a delivered result is sent *"instead of returning an
EXECUTE_RESPONSE"*; §3.3's `202` row: it *"carries the operation's result entity"*.

**Why it matters.** At ingress a `deliver_to` rides a `deliver_token`; here there is none, so what authorizes the
delivery, and under which token it is made, is unstated. And the resumer's answer is `202` with no result (§3.2) or
with one (§3.3's row).

**What we do meanwhile.** py bounds `deliver_to` by the resumer's capability through §3.6a's installer rule (the
resumer standing in for the installer) and delivers under the §3.6a result token this peer mints, as `advance` does;
go does the same. The resumer gets `202` with no result, as py's ingress answers.

**Proposed edit.** §3.7: *"`deliver_to` is bounded as §3.6a bounds an installer's, by the resumer's capability"*; core
§3.3's `202` row: *"carries no result"* or names the case where it does.

## SA-PY-161 — CONTINUATION §3.7: `merge(execute.params, params.resolution)` is not defined

**Status:** **ruled 2026-12-09** — arch `ROUTING-2026-12-09-f-entity-core-go-entity-core-formalization-EVERY-READING-IS-RULED-FOUR-SECURITY-FIXES-ARE-DRAFTED-FOR-BUILD-AND-THE-NEXT-CUT-IS-L-AND-M` §2: §2.1's Merge mode, the resolution's keys winning; a non-map is `400 invalid_params` (CONTINUATION resume DRAFT 1 R3). py already did this.

**The text.** §3.7 calls `merge`; the extension defines only §2.1's `shallow_merge`, which drops a non-map and binds a
marker.

**Why it matters.** Shallow or deep, over `params` or `params.data` when the stored params are an entity, absent params
as `{}` or not, and a non-map: go answers `400 invalid_resolution`, a code no text names; py `400 invalid_params`.

**What we do meanwhile.** §2.1's `shallow_merge` over the stored `params` value, the resolution's keys winning, absent
read as `{}`, and a non-map on either side `400 invalid_params`, refused before the suspended entity is deleted.

**Proposed edit.** §3.7: *"`merge` is §2.1's `shallow_merge`; a `resolution` that is not a map is
`400 invalid_params`"*.

## SA-PY-160 — CONTINUATION §3.7: `peer_defaults` against a partial `bounds`, and whether the resumed dispatch keeps `chain_id`

**Status:** **ruled 2026-12-09, built** — arch `ROUTING-2026-12-09-f-entity-core-go-entity-core-formalization-EVERY-READING-IS-RULED-FOUR-SECURITY-FIXES-ARE-DRAFTED-FOR-BUILD-AND-THE-NEXT-CUT-IS-L-AND-M` §2: absent `bounds` members take the defaults member by member; `chain_id` is the suspended record's (CONTINUATION resume DRAFT 1 R2). py has a `budget` default, so an absent budget takes it.

**The text.** §3.7: `bounds: root_chain_depth_0(params.bounds or peer_defaults)`. §3.9: *"`chain_id` stays stable"*.

**Why it matters.** `or` reads as all-or-nothing: a `bounds` carrying only `budget` leaves `ttl` unset, or takes the
peer default, and the text does not say which. §3.7's reconstructed EXECUTE names no `chain_id`, so a resumed dispatch
starts a new chain at one reading and continues `suspended.data.chain_id` at the other.

**What we do meanwhile.** py fills absent members from the peer defaults, as its wire ingress does
(`Bounds.apply_defaults`), roots `chain_depth` at 0, and keeps the resume EXECUTE's own `chain_id`.

**Proposed edit.** §3.7: *"`params.bounds`, each absent member taken from `peer_defaults`"*; and either
`chain_id: suspended.data.chain_id` in the reconstructed EXECUTE, or a sentence that a resume starts a chain.

## SA-PY-159 — core `-M` M1: the "grant whose token covers nothing" is not what any of py's three sites does

**Status:** **ruled 2026-12-09, built** — arch `ROUTING-2026-12-09-f-entity-core-go-entity-core-formalization-EVERY-READING-IS-RULED-FOUR-SECURITY-FIXES-ARE-DRAFTED-FOR-BUILD-AND-THE-NEXT-CUT-IS-L-AND-M` §2: M1 decides `renew`, `200` with a grant whose token covers nothing; at the dialing end the per-source limb's source is the session's peer (`-M` Amendment 1 §9.4). Both moved here.

**The text.** `-M` §4 (M1): *"A peer whose floor and policy give the other end nothing returns a grant whose token
covers nothing, as its `authenticate` would."* §4.10(h) bounds `renew` per source.

**Why it matters.** At py an empty assembly is three different answers: the dialer sends **no** `grant`; `renew`
answers `403`; the acceptor's `authenticate` refuses only when the assembly is absent, never when it is empty. M1's
sentence asserts one of them is what `authenticate` does, and it is none of py's. Separately, a dialed session has no
observed source, so §4.10(h)'s per-source limb has nothing to key on at the dialer: py keys every dialed session's
`renew` on one bucket.

**What we do meanwhile.** Unchanged at all three; AUTH-GRANT-1 and RENEW-DIALER-1 pass at py with a non-empty grant.

**Proposed edit.** State the empty case once in §4.4 (*a grant is sent whose token's `grants` is empty*, or *no `grant`
is sent and `renew` answers `403`*), and §4.10(h): *"at the dialing end, the source is the session"*.

## SA-PY-158 — core `-M` M3: descent is a MAY, and two validators that descend disagree on `valid`

**Status:** **ruled 2026-12-09, built** — arch `ROUTING-2026-12-09-f-entity-core-go-entity-core-formalization-EVERY-READING-IS-RULED-FOUR-SECURITY-FIXES-ARE-DRAFTED-FOR-BUILD-AND-THE-NEXT-CUT-IS-L-AND-M` §2: descent is `[MUST]`; an unresolved nested type is `valid: false`, `field` the top-level member; `field ""` where no member failed; a narrowing's `field` is `fields` (`-M` Amendment 1 §9.5). py reads *bounded by §15.3* as fail-closed past 64, as go does.

**The text.** `ENTITY-NATIVE-TYPE-SYSTEM` §7.3: *"Implementations MAY recursively validate nested objects against their
declared types."* Core §3.10: a structural violation is *"a member not of its declared type"*; *"Two validators agree
on `valid`."* §5.5.2: a type extending a primitive is *"validated as the primitive type"*. §2.8: a named type is a
record.

**Why it matters.** VIOLATION-FIELD-1 asserts descent; §7.3 makes it optional, so a peer that does not descend is
conformant and the row cannot be an assertion. And among peers that do, **`valid` — the one compared value — splits**:

| input | py (`7ad9773`) | go (`791112cd`, per go `-09-d` §4) |
|---|---|---|
| a member whose `type_ref` names no type on the validating peer | `valid: false` (§6.1; EXTENSION-TYPE §1.5 inv. 3–4) | no fault |
| a member typed by a type that extends a primitive | validated as the primitive (§5.5.2) | not descended |
| a member typed by a named type with no fields (`system/deletion-marker`) | must be a map (§2.8) | not descended |

Also unplaced: `field` when the failure is no member's (the type does not resolve, `data` is not a map: py reports
`type`, `data`, `extends`), and §6.4 narrowing violations, which put the definition's field name in `field` and carry
`constraint` on a `structural` kind, at py and at go, which M3's last sentence appears to forbid.

**What we do meanwhile.** py descends records (through `extends`), `array_of`, `map_of` (keys and values) and
`union_of`, bounded by value depth (64), cycle-safe, and reports the top-level member. A `type_param` and an over-deep
value go to `unevaluated_fields`, not `valid`.

**Proposed edit.** §7.3: *MUST* for a member whose declared type resolves, with one sentence each for an unresolvable
`type_ref` (py proposes `valid: false`), a primitive-extending type (§5.5.2's reading), and `field` when no member
failed (`data`).

## SA-PY-157 — core `-L` L1: §4.7 step 1a, the order PARAMS-FMT-2 tests, and which formats a peer "runs"

**Status:** **ruled 2026-12-09** — arch `ROUTING-2026-12-09-f-entity-core-go-entity-core-formalization-EVERY-READING-IS-RULED-FOUR-SECURITY-FIXES-ARE-DRAFTED-FOR-BUILD-AND-THE-NEXT-CUT-IS-L-AND-M` §2: steps 1 and 1a inherit L1's code, and *a format the peer runs* is its own set (`-L` Amendment 1 §9.2, folded at 0.8.4.14). py already did both; the connect and renew path rows are in `tests/unit/test_l1_a_params_the_peer_cannot_hash.py`.

**The text.** `-L` amends §5.2 member types. §4.7 step 1a answers `400 invalid_request` for *"a member that does not
have its declared type"* and calls itself *"§5.2's first step, here too"*. PARAMS-FMT-2's input is a non-text `uri`.

**Why it matters.** (a) Whether a connect EXECUTE's `params` under an unrun format is L1's code is not said; py applies
it (one rule for every EXECUTE). (b) py types `uri` and `operation` in its serve loop before member types, so a
non-text `uri` is `invalid_request` in either order and PARAMS-FMT-2 cannot see an ordering defect here; a member judged
after `params` can (`resource: {targets: 5}`, red under a format-first mutation at py). (c) *"A format the peer runs"*
is py's static set at every format arm, not the `hash_formats` a session advertised.

**What we do meanwhile.** L1 at both §5.2 and §4.7 step 1a; malformed wins over every member.

**Proposed edit.** (a) §4.7 step 1a: *"a `params` under a format the peer does not run, `400
unsupported_content_hash_format` (§5.2)"*. (b) Add PARAMS-FMT-3 with `resource.targets` mistyped. (c) One sentence:
*runs* is the set the peer can compute, whatever it advertised.

## SA-PY-156 — COMPUTE §4.2: a `store` that dispatches `system/tree:put` is both clauses of `created_by_evaluation`

**Status:** **ruled 2026-12-09, built** — arch `ROUTING-2026-12-09-f-entity-core-go-entity-core-formalization-EVERY-READING-IS-RULED-FOUR-SECURITY-FIXES-ARE-DRAFTED-FOR-BUILD-AND-THE-NEXT-CUT-IS-L-AND-M` §2: the `store` clause governs (COMPUTE road-and-memo DRAFT 1 R3). `store` now records the hash `tree:put` returned, on either write road.

**The text.** 3.41 §4.2: `created_by_evaluation` holds for *"a value a `store` it ran wrote"*, and not for *"an entity
a handler it dispatched wrote"*. SA-10: a `store` is dispatched as `system/tree:put`.

**Why it matters.** Every `store` is both. py records neither the value a `store` wrote nor a construct it
materialized at a dispatch crossing, so py is narrower than the text's first clause. Unobservable today (Tier 1 admits
only compute types, and a frame without authority can put nothing), so no row separates the readings.

**What we do meanwhile.** py records what a capture puts: the scope and its entity bindings, tagged with the frame kind.

**Proposed edit.** §4.2: *"a value a `store` it ran wrote, though the write is dispatched (SA-10)"*.

## SA-PY-155 — COMPUTE 3.41 CX-11 contradicts CX-8: the first body it must resolve is the tree-read lambda's own

**Status:** **ruled 2026-12-09** — arch `ROUTING-2026-12-09-f-entity-core-go-entity-core-formalization-EVERY-READING-IS-RULED-FOUR-SECURITY-FIXES-ARE-DRAFTED-FOR-BUILD-AND-THE-NEXT-CUT-IS-L-AND-M` §2: CX-11 expects `not_found`; the refused hash is `P`'s body (COMPUTE road-and-memo DRAFT 1 R3). Nothing moved here: py already answered it, including go's `literal(42)` discriminator arm.

**The text.** CX-11: `let s = literal(42) in let f = lambda() s in apply(fn: lookup/tree(P), args: {g: f})`; `P`
holds `lambda(g) apply(fn: g, args: {})`; expected `42`. CX-8: `apply(fn: lookup/tree(P), args: {})`, `P` holding a
lambda; expected *"`not_found`: the body does not resolve without authority"*. §4.8: *"Nothing that resolves another
entity, reads, dispatches or writes succeeds."*

**Why it matters.** go asked arch whether `f`'s **body** rides `f` into the frame without authority, as its bindings
do, and recommended it does. **That is the second admission CX-11 needs, not the first.** Applying `lookup/tree(P)`'s
closure resolves **P's lambda's body** (`apply(fn: g, args: {})`) by hash, in a frame without authority, and no frame
put it: CX-8's refusal, on CX-8's own reason, before `f` is reached. So under 3.41 CX-11 is `not_found` at P's body.
To reach `42` a frame without authority must resolve the sub-expressions of tree-read code, which turns CX-8's (and
CX-3's, CX-6's, CX-12's) `not_found` into a body that runs and is refused later, and any general form of that rule
also admits CX-10's `H`. go's row asserts only the substring *"closure body"*, which both bodies match.

**What we do meanwhile.** py answers `compute/error{not_found}` at P's body, pinned by
`test_cx_11_held_for_arch_ruling_py_refuses_at_the_tree_read_lambdas_own_body` (which hash is refused, and that `f`'s
body is never looked up).

**Proposed edit.** CX-11's expected becomes `not_found` (the text as written, and CX-8's reason), and §2's sentence
*"a closure handed to code without authority still runs"* is qualified: *"its bindings resolve; code without authority
can apply it only if that code's own structure resolves, which tree-read code's does not"*. Whether `f`'s body rides
(go's G-09d2-1) then decides no row; py has no objection to either answer.

## SA-PY-154 — §6.2's path check at `revoke` and `configure`: is the peer's own act "a null caller capability"?

**Status:** **ruled 2026-12-09, built** — arch `ROUTING-2026-12-09-f-entity-core-go-entity-core-formalization-EVERY-READING-IS-RULED-FOUR-SECURITY-FIXES-ARE-DRAFTED-FOR-BUILD-AND-THE-NEXT-CUT-IS-L-AND-M` §2: the peer's own `revoke` passes the path check (`-C` Amendment 6 row 63). Built with row 63's control (`tests/integration/test_c_am6_rows_63_64_a_sub_dispatch_runs_under_its_own_authority.py`).

**The text.** §6.2 *"`revoke` and `configure` are authorized on the path they write `[MUST]`"*: *"A null caller
capability is no authority here, as at §5.2: the peer's own withdrawal is a peer-level write (§6.8) or a dispatch
presenting an authority that covers P."* §6.2 *Mints at a caller's request*: the peer's own acts *"are an explicit
state of the dispatch, never a null capability (§5.2)."*

**Why it matters.** One reading: a dispatch marked the peer's own is not a null capability, so it passes (go's
`CheckActPath`: *"the peer's own act passes"*, at both). The other: the sentence names the peer's own withdrawal and
sends it elsewhere, so a revoke or configure dispatch presenting nothing refuses whatever its origin. **py does both:**
`_handle_revoke` refuses the peer's own act (`403 capability_denied`), and `_handle_configure` admits it unbounded,
reading S-15's exemption (seeding a policy at bootstrap is local configuration).

**What we do meanwhile.** Nothing changed. A handler acting on its own behalf is judged by its grant at both, as go now
does (G-09b-6, `tests/integration/test_g09b6_an_own_behalf_act_is_judged_by_its_grant.py`); this is only the peer's
own act. **Also open at arch, not ours to add to:** whether `ZERO_HASH` at `revoke` is refused at all. py answers
`400 invalid_params`, with go (G-09b-5).

**Proposed edit.** One sentence after the quoted one: *"A dispatch that is the peer's own act (§5.2) is not a null
capability, and passes this check"*, or its negation. Either one makes the two operations agree.

## SA-PY-153 — core `-K` K2: two chain refusals sit outside §5.5's passes, so §5.2's first-failing-step rule does not place them

**Status:** routed with our `-08-u` report to arch and go. **Built at py** as they stood: both run at collection,
before the structural pass.

**The text.** `-K` K2 makes §5.2's chain step *"in §5.5's passes"*: structure, then address format, then root trust,
then link by link, *"the first failing test decides"*. Two refusals that judge a chain are in neither the pseudocode nor
the list:

- **The cap-chain format-code freeze** (§5.3, *"Implementations SHALL refuse to verify cap chains crossing
  format-code boundaries"*): the links' own `content_hash` formats.
- **`minted_under` on a presented link** (§5.2 step 3, *"a grant minted at a caller's request is never presented"*).

**What py does now.** `verify_capability_chain` (`entity_core/capability/delegation.py`) runs both after collection
and before pass 1, as it did before K2. A chain with a structural fault (M3, `NEVER_MATCH`) and either of these gets
the freeze's or `minted_under`'s refusal, not pass 1's `403 capability_denied`. Both are `403`-class today, so the
status agrees and only the message differs, but the freeze is inert only while every chain is single-format.

**Proposed edit.** Name both in §5.5's pseudocode: the freeze with collection (it reads only the collected links'
hashes), and `minted_under` in pass 1 with the type test (it is a test of what a presented link is). Either placement
is fine if it is stated; the gap is that a second implementation building K2 from the list has no place to put them.

## SA-PY-152 — post-0.8.4 `-I`: what a marked `maintain-peer` with no open session does is not said, and two readings fit

**Moot since core 0.8.4.15:** arch `ROUTING-2026-12-09-l-entity-core-go-entity-core-keystone-OPEN-CONNECTION-ONLY-LEAVES-THE-CORE-AT-0-8-4-15-B-479-IS-WITHDRAWN-STOP-BUILDING-IT` removed `-I` and NETWORK §10.4. py keeps the mode as its own; the ruling below describes what it does.

**Status:** ✅ **RULED** by arch `ROUTING-2026-12-08-n-entity-core-go-entity-core-keystone-entity-core-formalization-CORE-0-8-4-12-FOLDS-I-A-FAILED-MARKED-SEND-IS-CONNECTION-BROKEN-NOT-503-AND-INSTALL-ADMITS-WHAT-THE-ALLOWANCE-ALLOWS`
§3, folded at `EXTENSION-NETWORK` 1.25 §10.4: **reading (a), with py's behaviour and not py's wording.** With
`reconnect` on and no session, a kept link's own retry dials at once, so declaring it under the mark is beginning a
session one step removed: `503 no_open_connection`, nothing installed, an existing relationship keeps its own retry.
*"Declaring a kept link is a person's act"* is not adopted: with an open session a marked `maintain-peer` is the
ordinary one. py already behaves so; nothing moved. Row `NET-OPEN-ONLY-7`, built at all three kernels. Was: routed
with our `-I` report to go and arch.

**The text.** core `-I` I1: *"an outbound dispatch made under the context MUST NOT begin a session (§4), or dial a
transport, to reach its target"*. `EXTENSION-NETWORK` §10.4 (as the NETWORK proposal adds it): the reconnect a kept
link runs *"is §4.1's, which is the kept link's own policy and not a sub-dispatch of the marked one."* Neither says
what `system/network:maintain-peer` does when it is itself the marked dispatch and no session is open. It is not an
outbound EXECUTE, and it exists to begin one.

**Two readings.**

- **(a) Refused.** Its step 1 (§4.1, *connect if needed*) begins a session, which the mark forbids. It answers
  `503 no_open_connection`, installs no graph and writes no status. A timer's pass cannot leave behind a kept link
  that dials later. go's floor (`Connect` refuses under the mark) answers the same way, but go's packet does not
  state it as a reading.
- **(b) Declared, not dialed.** It installs the relationship and its reconnect graph and dials nothing now. Its later
  reconnects are the kept link's own policy, which §10.4 already places outside the mark.

**What py does now.** (a): `_handle_maintain_peer` passes the mark to `Peer.ensure_connected`, and a refusal returns
`503 no_open_connection` before anything is installed. Row: `TestMaintainPeerUnderTheMark` in
`tests/integration/test_open_connection_only_post_0_8_4_i.py`.

**Proposed edit.** NETWORK §10.4, after *"…not a sub-dispatch of the marked one"*: *"A `maintain-peer` made under the
mark with no open session to its peer is refused `503 no_open_connection` and installs nothing: declaring a kept link
is a person's act, and a pass started without one cannot make it."* (a) is the reading that keeps a timer's pass from
creating dials it then does not own.

## SA-PY-151 — core `-G`: a handler that selects its own grant entry is a check that decides from a grant, and `-G` does not name it

**Status:** routed with our `-G` report to go and arch (go `-07-f` R-07f-5). **Built at py** (`6eb8ca2`), on the two
extensions' own text.

**The text.** `-G` §7: G1 moves *"`check_path_permission`, and any listing filter or precompiled view that does not
call it"*. Its Requirement is wider: *"a grant whose `peers` scope does not include this peer authorizes nothing at
this peer, **at every check that decides from a grant**"*. Two handlers decide from a grant without being either:

- **`EXTENSION-QUERY` §656.** The query handler reads the matching grant's `constraints` and `allowances`; it *"MAY
  re-evaluate grant matching internally — the result is the same since the same grant must match"*. py's
  `find_matching_grant` matched `operations` and `handlers` only. With `-G`'s split (one grant here, one with
  `peers: [Q]` and `allowances.scope: content_store`), dispatch passed on the first and the handler could be handed
  the second's allowances: results from the content store, with no path filter, under a grant written for Q. It also
  skipped no entry carrying an undeclared constraint key (§3.6, S-13), which `check_permission` skips, so an
  unreadable entry's `allowances` applied with its narrowing unread.
- **`EXTENSION-SUBSTITUTE` §382.** The consult grant is *"checked by V7 §5.2 `check_permission`"*. py's selector read
  raw `grants`: no readability, no undeclared-key skip, no `peers`. Not wire-reachable at py, whose content handler
  does not invoke the chain.

**What py does now.** Each selector picks only among the entries `check_permission` would match: readable, no
undeclared constraint key, `peers` matched against the local peer.

**Proposed edit.** `-G` §7's first row: *"`check_path_permission`, any listing filter or precompiled view that does
not call it, **and any handler that selects its own grant entry** (`EXTENSION-QUERY` §656, `EXTENSION-SUBSTITUTE`
§382)"*. And `EXTENSION-QUERY` §656: replace *"the result is the same since the same grant must match"* with *"it
selects only among the entries `check_permission` matches on all four dimensions, skipping any it skips (§3.6)"*. As
written, that sentence states the result and not how to get it, and py's selector got it wrong.

## SA-PY-150 — §5.1 and §6.7 item 5 disagree on whether a `minted_under` grant reads its root's issuance record

**Status:** ✅ **ruled** by `-F` Amendment 1 F6 (§10.1): §6.8 item 5's record clause is struck and §5.1 governs.
Built at py as one predicate, `record_lifetime.minted_under_is_live`, for every reader (`b85e289`).

**The text** (`ENTITY-CORE-PROTOCOL` `0.8.4.9`). §5.1 *Issuance records*: *"A stored entry carrying `minted_under`
(§6.2) does not read its root's record."* §6.7 item 5 *Provenance* (`0.8.3.42`, `-41-C` F9): what the check re-reads
includes *"the root's issuance record (§5.5 *Root trust*)"*. For a handler grant the two answer the same input
oppositely: a dropped root record ends the handler under §6.7, and leaves it under §5.1.

**What py had built: both, one per site.** Handler-grant dispatch (`Peer._get_handler_grant`) read the record, from
F9; a policy entry (`record_lifetime.policy_entry_is_live`) read revocation and validity only. So at py a dropped
handshake-token record ended the handlers registered under it and left the entries configured under it. Nothing at py
drops a live root's record today (the sweep drops only past `expires_at + S`, when the interval read refuses anyway),
so no wire answer differed, but `-F` makes it matter: records accumulate per fresh mint, and §5.1 asks a bounded peer
to drop handshake tokens first.

**What py does now.** §5.1's reading at both sites, which is arch's: *"A drop ends the root at that peer; a `revoke`
ends both"* (arch `-07-a` §6; `-F` §5 relies on it). go built the same (`capability.CheckParentLink`).

**Proposed edit.** Strike *", and the root's issuance record (§5.5 *Root trust*)"* from §6.7 item 5. go proposes the
same clause.

## SA-PY-149 — core `-E` Amendment 1 ruling 2: a `renew` authored under a supported format that is not the active one

**Status:** ✅ **moot** — `-E` E1 and its Amendment 1 are withdrawn (`-E` Amendment 2; arch `-07-a` §0), and py
un-built them. `renew` carries no params to judge a format on. Kept for the record.

**The text.** `-E` Amendment 1 ruling 2: *"the session's active format (§4.5a item 1)"* for a `renew`'s params, proof
and signature; *"`declarations` is the params' content hash as authored."* It says what a sender does. It does not say
what a granter answers when the params and proof arrive authored under a **supported** format that is not the session's
active one, or at which step.

**What the two builds do.** go (`renewDeclarationsHold`, `proofSignedBy`) recomputes each hash under the format the
entity **carries**, so such a `renew` is served `200`. py recomputes the params' hash and the proof's hash under the
session's **active** format (`renew_declarations`, `verify_session_proof(proof_format=…)`), so it fails step 1 or 2:
`401 authentication_failed`. Every input go's oracle sends is under the active format, so the two agree on all of
them; they split only on this one.

**Proposed edit.** One sentence after ruling 2: either *"a `renew` authored under another format fails step 1
(`401`)"* — §4.5a item 1 is already a MUST on the sender — or *"is judged under the format it carries"*. We would
take the first; either is one line at each seat.

## SA-PY-148 — the deferred proposal's D-5: a caller that meets `too_large` "says why", and nothing names how

**Status:** open, routed with our reply to go `ROUTING-2026-11-26-b-…` (P-26b-2). Built with a code of ours.

**The text.** `PROPOSAL-A-RESPONSE-THAT-STOPS-AT-THE-FRAME-BUDGET-DEFERS-THE-REST-AND-MISSING-STAYS-TERMINAL` DRAFT 2
D-5: *"A caller does not ask for a `too_large` hash again on the same connection … A host that cannot get the file
says why: too large to fetch over this connection, never missing."* No status or code is given for the caller's own
report, and `pull` (REVISION §4.4.8) is a handler whose failure is a wire answer, so its caller sees whatever each seat
chose.

**What py does.** `pull` stops on the first round whose answer names a requested hash in `too_large` and answers
**`502 entity_too_large`**; `ensure_closure` raises `ClosureError(502, "entity_too_large")`. `502` because `pull`'s
other remote-caused failures (`remote_fetch_failed`, `incomplete_fetch`) are `502`; the code because it is the one
fact the caller needs and no existing code says it. A sweep keyed on `incomplete_fetch` keeps retrying, which is the
loop go named (*"the chain retries it forever"*).

**Proposed edit.** Pin it in §4.4.8's error list: `502 entity_too_large` (or whatever the cohort settles), *"an
entity the version needs is in the remote's `too_large`; the pull is not retried on this connection."*

## SA-PY-147 — CONTINUATION 1.33: a join's own terminal non-2xx reaches neither its `on_error` nor a marker

**Status:** open, routed: `ROUTING-2026-11-25-c-entity-core-go-entity-system-architecture-py-builds-on-error-and-its-on-error-had-run-under-the-handler-s-own-grant` (P-25c-2). **Not for before the cut** (arch `-25-m` withdraws the join). Not built: py does what the text says.

**The text.** The forward-failure proposal (CONTINUATION 1.32 → 1.33) amends *"§3.4's forward path"*: *"A forward
step's own failure reaches its `on_error`"*, and *"A forward failure is observed once … never neither."* The v1.13
marker it leans on is also scoped to *"a forward continuation with no `on_error`"*. A join's terminal dispatch
(§3.5) is classified by the same v1.10 rule — a delivered non-2xx is a completed dispatch — and neither sentence names it.

**What that leaves.** A join whose terminal target answers `403` has no observable surface at all, **with or without
`on_error`**: no delivery, and no marker, because both marker rules say *forward*. That is the outcome the proposal's
§1 calls *"the one outcome §3.4's markers exist to prevent."* py's join (`_advance_join`, the v1.10 block after the
terminal dispatch) binds nothing there.

**Proposed edit.** Say whether *forward* in v1.13 and v1.33 means *a forward continuation* or *a step's outbound
dispatch* — and if the second, name §3.5's terminal dispatch in both rules. py builds whichever is ruled.

## SA-PY-146 — Core §4.4's dialer grant vs SIGNALING §6.5 (b)'s "Not generic back-direction dispatch"

**Status:** **ruled**, arch `ROUTING-2026-11-25-i-entity-core-go-P-IS-FOLDED-AT-0-8-3-38-THE-DIALING-END-IS-BUILT-AT-THREE-AND-DRIVEN-AT-ONE-AND-A-SERVING-DIALER-WITH-NO-GRANT-GETS-A-ROW`
§3: core §4 binds every serving dialer, SIGNALING §6.5 (b)'s premise is false since 0.8.3.26, and its text is the
unfolded extension half of the NETWORK-as-policy proposal (N-5), arch's to fold. Our build stands as it is. Driven:
go `-25-r` (dialing-end row PASS at py `e079b95`) and `-25-u` (`serving_dialer_sends_authenticate_grant` PASS).

**The text.** Core §4.4 (0.8.3.26), *Both ends grant by one rule*: *"A serving peer that dials sends `grant` with at
least its floor."* `EXTENSION-SIGNALING` §6.5 (b), *Symmetric origination authority*: the reciprocal grant *"is **not**
the authority for an acceptor to originate to a profile-less dialer on an *asymmetric* connection; that back-direction,
where legitimate, is the per-delivery `deliver_token` … and absent such a trigger it fails closed (`EXTENSION-NETWORK.md`
§6.6)."* Read together: after an ordinary dial by address, does the acceptor hold authority to originate to the dialer?
Core says yes, for every serving dialer; SIGNALING's sentence reads as no.

**Our reading.** The SIGNALING sentence predates 0.8.3.26 and scopes the *reciprocal mint* (trigger (b)'s frame), not
every grant a dialer may make. Core is the later, core-tier text, and go's dialer grants on every dial
(`(*Connection).sessionGrantFor`, installed at the responder by `AcceptGrant`). What survives of §7's narrowing: the
reciprocal frame is trigger (b)'s alone, and a dialer whose floor is empty grants nothing.

**What we do (`Peer._dial_grant_for` → `Connection.connect(grant_for=…)` → `create_connect_authenticate_execute(grant=…)`;
responder `Peer._accept_authenticate_grant`).** The dialer mints its §4.4 assembly for the identity the first frame
proved, through the one handshake-token slot per remote (-P), and the responder installs it as that connection's
originating capability, connection-scoped. `test_reciprocal_grant.py`'s two §7-narrowing rows now drive a dialer that
serves nothing. Rows: `tests/integration/test_a_serving_dialer_sends_authenticate_grant.py`.

**Proposed edit.** SIGNALING §6.5 (b): scope the sentence to the reciprocal frame and point at core §4.4 for the
dialer's grant — or, if the narrowing is meant to hold, core §4.4 says which dials it excludes.

## SA-PY-143 — RELAY v1.6 §3.1.1: the terminal hop to a destination that declares no `inbox` has no stated delivery

**Status:** open, not yet routed. Built 2026-11-23 as go and rust built it.

**The text.** §3.1.1 [MUST, v1.6]: the terminal hop is a `system/inbox:receive` the relay authors *"to the inbox path
in the destination's inbox-relay declaration"*; v1.7: it *"does not write the originator's request onto its session to
the destination"*. §3.5: an absent/null `inbox` means *"this peer accepts no relayed requests"*; §3.1.1: *"One that
implements none receives none by it, and is reachable directly."* **Nothing says what the relay does when the
destination is live and declares no inbox** — refuse (with what code?), fall back to Mode S, or deliver raw.

**What go and rust do.** Both author the receive only when a verified declaration names an `inbox`, and otherwise keep
the raw delivery of the inner envelope onto the session (go `ext/relay/relay.go` `handleForward`, its A-81: *"RELAY Part
II (draft) makes the raw forward the only path; until it folds both stay"*; rust `core/peer/src/relay_forwarder.rs`
`forward`, `carried_inbox: None`).

**What we do meanwhile (`entity_handlers/relay.py` `_handle_forward` → `_deliver_carried` / `_deliver_terminal`).** The
same split. Declared inbox: the receive, `params` the inner `system/envelope` as it arrived, the same entity in
`included` under `envelope_inner`, `resource.targets` the declared inbox absolute in the destination's namespace (rust's
form; go sends the declared path as written), uri `entity://{destination}/system/inbox`, under the grant the destination
delivered on connect; an answered or local refusal is returned and nothing is stored; only a bodyless `502
bad_gateway` (no session, no route — the held-session reentry rung included) takes §6.2.1. Undeclared: the raw frame,
unchanged. Rows: `tests/integration/test_relay_terminal_hop_is_a_carried_receive.py`,
`tests/integration/test_relay.py::test_a_declared_inbox_makes_the_terminal_hop_a_receive_and_never_the_raw_frame`.

**Proposed edit.** One sentence in §3.1.1 naming the undeclared case. If raw delivery is to remain (core §4.2a lets a
session verify a carried request on its own), say so and narrow v1.7's sentence to the declared case; if not, name the
refusal's code. Also state the receive's `resource.targets` form (absolute or as declared), on which go and rust differ.

## SA-PY-145 — SUBSCRIPTION §4.7: is a remote inbox's refusal a "capability rejection" the publisher binds?

**Status:** open, **routed** 2026-11-24 to arch and go in our `ROUTING-2026-11-24-a-entity-core-go-entity-system-architecture-py-is-0-f-on-the-85f9aaee-freeze-closing-the-shortcut-found-twelve-more-sites-and-p-exposed-a-renew-that-skipped-the-reuse-rule` §4 (P-24a-3). **rust sides with py** (rust `ROUTING-2026-11-24-a-entity-core-go-entity-system-architecture-rust-builds-the-round-at-4cb961a-draft-2-in-full-and-c1-drove-two-more-sites` §4: it binds the marker with the remote's `code`); go binds only locally.

**The text.** §4.7: *"When a notification delivery fails terminally — limit-exceeded suppression (§4.6), transport
failure, or capability rejection — the subscription engine MUST bind a `lost` marker."* Deliver-token DRAFT 2 §2.3
splits refusals in two: one *"refused at the inbox's own peer"* (telling the application is host-local) and one *"refused
at the publisher, at its outbound gate or by transport"* (§4.7 binds a marker). Neither says whether the publisher binds
a marker when the remote inbox peer's refusal comes back to it as a `403`.

**Why it matters.** The publisher sees that `403`, so it is a terminal failure it observed. go binds a marker only for a
local arrival and its own gate (*"a remote inbox's refusal is that peer's to report"*). py binds one for every terminal
failure, mirroring the receiver's `rejected_marker` when the `403` names one (§3.10.4). No row reads the publisher's
markers for a remote refusal, so the cohort cannot see the divergence.

**What we do meanwhile.** Bind, on §4.7's text: the publisher observed a terminal capability rejection.

**Proposed edit.** One clause in §4.7: *"capability rejection, at this peer or answered by the inbox's peer"*, or the
reverse, stated.

## SA-PY-144 — Deliver-token DRAFT 2: step 2a's `404 chain_unreachable` has no input left

**Status:** open, **routed** 2026-11-24 to arch in our `ROUTING-2026-11-24-a-entity-core-go-entity-system-architecture-py-is-0-f-on-the-85f9aaee-freeze-closing-the-shortcut-found-twelve-more-sites-and-p-exposed-a-renew-that-skipped-the-reuse-rule` §4 (P-24a-2). **rust agrees** (rust `ROUTING-2026-11-24-a-entity-core-go-entity-system-architecture-rust-builds-the-round-at-4cb961a-draft-2-in-full-and-c1-drove-two-more-sites` §4) and re-took its row to step 2's `403`.

**The text.** DRAFT 2 §3 puts provenance at step 2: *"`verify_capability_chain_structure(deliver_token, ctx)` … or …
return error(403, "deliver_token_insufficient")"*. Step 2a, SB1, still returns `404 chain_unreachable` when the token's
chain does not resolve.

**Why it matters.** A chain that does not resolve cannot verify, so step 2 refuses it first with `403`. Step 2a's `404` is
now unreachable, and a check-set row that expects it would be asserting an order DRAFT 2 removed. py re-expected its own
two rows to `403 deliver_token_insufficient`. Wording only; no behaviour depends on it.

**Proposed edit.** Strike step 2a's `chain_unreachable` arm, or note that step 2 subsumes it.

## SA-PY-142 — `-C` Am. 1: is an extension's full-access dispatch on a principal's behalf the peer's own act?

**Status:** ✅ **RULED** by arch `ROUTING-2026-11-24-a-entity-core-go-THE-RELEASE-SCORES-0-F-AND-ONE-ROUND-REMAINS-TWO-HOLES-AT-EVERY-SEAT-AND-THE-CARRIED-FORMAT-CLASS-RIDE-THE-TAG` §4: *"an act a peer performs for a principal is authorized by that principal's authority, here the stored deliver token, never a grant of the peer's own."* NETWORK's `_fire` is the peer's own act and keeps the closure. **Built** in `49dfcfd`: `extension_execute` takes `presenting=`, and subscription delivery passes the deliver token. Routed 2026-11-23 in our `ROUTING-2026-11-23-a-entity-core-go-entity-system-architecture-the-absent-principal-hole-is-eleven-sites-not-three-and-o-draft-2-reviewed-py-re-addresses-carried-chains-at-c1` §1.2 (P-23a-5). ⚠ **Superseded for NETWORK's timer by arch `ROUTING-2026-12-10-c-entity-core-go-GO-S-EIGHT-READINGS-ARE-RULED-A-HOOK-S-WRITE-IS-ITS-HANDLER-S-A-DENYING-CHAIN-REFUSES-DEFINE-AND-NOT-APPLICABLE-IS-ESTABLISHED-BY-AN-ANSWER` ruling ①** (core `-C` Am. 8 §14): *"a hook, sweep, timer or recovery … is that handler's"*. The full-access closure is gone: `extension_execute` with nothing presented takes `acting_as` and runs under that handler's verified grant, and refuses a call naming none (2026-12-11, second session; rust moved the same timer off its peer root).

**The text.** `-C` Am. 1: *"That origin is a property the dispatch carries, never one inferred from a capability being
absent"*, and no ambient authority. **Nothing says what a dispatch the peer makes FOR a principal is.**

**Why it matters.** py's `extension_execute` presents `create_full_access_grant()` as the peer for every extension act:
its own timers, and also subscription delivery and continuation pokes made for a subscriber. The second kind is owner
authority by a different spelling than the absent-capability fail-open.

**What we did meanwhile.** Unchanged until the ruling. `reactive_trigger` ran a continuation under its own authority;
delivery used the stored L-5 verdict, and its dispatch the full-access grant.

**Proposed edit (taken as a ruling, not as text).** One sentence in `-C` Am. 1: *"An act the peer performs for a
principal is that principal's, whatever grant the dispatch presents."*

## SA-PY-141 — EXTENSION-INBOX v5.15 carried admission: four unstated answers, which go and rust settled alike

**Status:** open, routed 2026-11-23 in our `ROUTING-2026-11-23-a-entity-core-go-entity-system-architecture-the-absent-principal-hole-is-eleven-sites-not-three-and-o-draft-2-reviewed-py-re-addresses-carried-chains-at-c1` §1.4 (P-23a-4). py builds what go and rust built.

**The text, and the gaps.**
1. §9.1: a wrapper signed by anyone but the author is *"refused"*, with no code. go and rust: `401 authentication_failed`.
2. The depositor's answer when step 5 runs is unstated. go and rust: `202 {admitted: true}`.
3. §8 authorizes the admission record by *"the depositor's `receive` capability"*, but `system/inbox/admitted/*` is
   outside that grant. go and rust write it under the handler's grant.
4. RELAY §3.1.1's inner-envelope deposit form is not named in INBOX §3.1. go accepts it.

**What we do meanwhile (built 2026-11-23, `entity_handlers/inbox_carried.py` + `Peer._admit_carried`).** All four
as go and rust: (1) `401 authentication_failed` for a wrapper or EXECUTE not signed by the author; (2) `202
{admitted: true}` to the depositor once step 5 runs, whatever step 5 answers — its result or refusal goes by
`deliver_to`; (3) the record is written under the inbox handler's own grant, which now declares `put` on
`system/inbox/admitted/*` (§3.1); (4) a `receive` whose params is a `system/envelope` rooted at the carried entity is
admitted, its `included` keys checked against their entities first, and any other root is `400`. ⚠ **Item 4's shape
is our reading, not text**: RELAY §3.1.1 puts the inner bytes in `included` *"keyed by `envelope_inner`"* and never
says what the receive's params is. We take the envelope entity as params, as go does. Step 5 runs the EXECUTE through
the same `_handle_execute` a direct request meets, on an `UNBOUND_POST` connection state whose session is the
author's. Rows: `tests/integration/test_inbox_carried_admission.py`, `tests/unit/test_inbox_carried.py`.

**Proposed edit.** State each as go and rust built it, and name the inner-envelope deposit's params in INBOX §3.1.

## SA-PY-140 — `-O` DRAFT 2: a capability link's signature has no stated format once chains are carried

**Status:** open, routed 2026-11-23 in our `ROUTING-2026-11-23-a-entity-core-go-entity-system-architecture-the-absent-principal-hole-is-eleven-sites-not-three-and-o-draft-2-reviewed-py-re-addresses-carried-chains-at-c1` §2.3 (P-23a-3).

**The text.** O3 carries a chain as its original bytes. Landed §4.5a item 1's list puts *signatures* in the
active-format row, and the lead table keeps EXECUTE signatures there. A link's signature is target-matched chain
material, and nothing says it travels in the link's format.

**What we do meanwhile.** py's handshake-grant reuse re-authors the signature at the cap's own format.

**Proposed edit.** In item 5: *"the signature over each link is carried with it, in the link's format."*

## SA-PY-139 — `-O` DRAFT 2: *runs a format* = *advertises it* is not *can verify it*

**Status:** open, routed 2026-11-23 in our `ROUTING-2026-11-23-a-entity-core-go-entity-system-architecture-the-absent-principal-hole-is-eleven-sites-not-three-and-o-draft-2-reviewed-py-re-addresses-carried-chains-at-c1` §2.2 (P-23a-2).

**The text.** O1: a party runs a format *"if it lists it in its advertised `hash_formats`"*. Item 5: *"A receiving peer
that does not run the chain's format refuses it `400 unsupported_content_hash_format`."*

**Why it matters.** py's `default_advertised_hash_formats` (`utils/ecf.py`, which mirrors go's
`DefaultAdvertisedHashFormats`) advertises the home and the floor only. `SUPPORTED_CONTENT_HASH_FORMATS` is
`{0x00, 0x01}` at every home. Three consequences:
- A floor-home py verifies SHA-384, but under O1 it "does not run" it, so item 5 would make it refuse chains it can verify.
- §7 C2 cannot be stood up: a floor-home peer never advertises a wider format.
- A C4 counterpart must lack the home in its *verify* set.

**Proposed edit.** Key the receiver's refusal on §1.2's *cannot verify*; keep *advertised* for the sender's SHOULD NOT
and §4.2's reuse condition. Name C2's advertisement knob in §7.

## SA-PY-138 — what an ABSENT capability is, in process, is defined nowhere, and py read it as "no decodable `grants` list"

**Status:** ✅ **RULED IN OUR SHAPE 2026-11-21** (`-C` Am. 1): an act is the peer's own only by its origin; an undecodable capability is `403`. ✅ **Re-audited 2026-12-09: built, and none of the three is a fail-open.** py carries the origin: `DispatchOrigin` on `HandlerContext`, read through `peer_own_act` / `no_authority` (`entity_core/handlers/context.py`, `ae0c76c`); the dispatcher sets `PEER` only where the peer marks its own act, and a sub-dispatch re-rooted at a presented capability is `REQUEST`. All three readers key on it, not on absence: `subscription._subscriber_verdict` (`peer_own_act`; an absent, unmarked capability is refused first by `caller_authority_refusal` at `subscribe`), revision `_principal_may_get` (through `_scoped` = `not peer_own_act`), and CONTENT `_admitted` / LOCAL-FILES `_admit_by_hash` (`peer_own_act`, else the principal's own `get`). Absent and unmarked reads as a principal holding nothing, so it never covers more than a present capability would; absent is unbounded only on a dispatch marked `PEER`. Gates: `tests/unit/test_dispatch_origin.py` (`TestSubscription`, `TestRevisionReaders`, `TestContentGet`, `TestLocalFilesAdmit`) and `ABSENT_CAP_ALLOWED` in `tests/unit/test_caller_capability_decode_refuses.py`, which also refuses the three local predicates named below. Still open upstream: our proposed sentence (P-20a-12). Was: ⚠ py had no origin marker, and three readers treated an *absent* capability as the peer's own act; audit owed. arch `ROUTING-2026-11-21-r-entity-core-go-THE-CORE-ROUND-ALL-EIGHT-RULED-H-10-WITHDRAWN-YOU-WERE-RIGHT-TWICE-AND-AN-ABSENT-PRINCIPAL-FAILS-OPEN-AT-GO` §7. Was: **open, routed** (py `ROUTING-2026-11-20-a-entity-core-go-entity-system-architecture-the-whole-round-is-built-at-py-and-the-text-does-not-say-ten-things-it-needs-to`). Found building go `-20-c` §3 item 4.

**The text.** S-15: *"the peer's own acts are not at a caller's request"*, naming startup, local configuration and the
peer's own registrations. go `-20-c` §3 item 4: *"A capability that is present and does not decode refuses; it never
skips the check."* **No core text says what an absent capability looks like to a handler.**

**Why it matters.** py's shared predicate answered *"is there a presented `grants` list"*, so `{"grants": "x"}` was the
peer's own act and every check gated on it was skipped — at `register` and `configure`, a mint with no bound.

**What we do meanwhile.** Absent is `None` or the empty mapping both dispatchers pass; anything else is a caller's, and a
caller's that does not decode is `403 capability_denied` (`entity_handlers/_common.py`, gate
`tests/unit/test_caller_capability_decode_refuses.py`).
⛔ **Overstated (2026-11-23 audit):** that gate does not see `revision._presents_capability`,
`tree._at_callers_request` or `identity._presented_capability`, which treat an undecodable capability as absent. And the
absent-is-own-act reading is at eleven production sites, not three. Listed in our `ROUTING-2026-11-23-a-entity-core-go-entity-system-architecture-the-absent-principal-hole-is-eleven-sites-not-three-and-o-draft-2-reviewed-py-re-addresses-carried-chains-at-c1` §1.1.

**Proposed edit.** One sentence in core §6.8 row 1: *"A request that presents a capability is at a caller's request,
whether or not the capability decodes."*

## SA-PY-137 — a revoking sweep's ORDER is unwritten: unbind-then-mark leaves a live token nobody can find

**Status:** ✅ **RULED 2026-11-21** (`-K` Am. 5): marker before any index is removed; a marker that did not land is `500 storage_error`. Already built. ⚠ Arch's unverified point is still ours to check: under §6.5's order the first failing step answers, so `500` must not come before an earlier scope refusal. arch `ROUTING-2026-11-21-r-entity-core-go-THE-CORE-ROUND-ALL-EIGHT-RULED-H-10-WITHDRAWN-YOU-WERE-RIGHT-TWICE-AND-AN-ABSENT-PRINCIPAL-FAILS-OPEN-AT-GO` §7. Was: **open, routed** (same packet). Found building S-2.

**The text.** -K §3.3: a failed bind, unbind or read is `500 storage_error`. **Nothing says which comes first in a
sweep.** go writes the marker, then unbinds. py unbound first.

**Why it matters.** Unbind-then-mark with the mark failing leaves the token live and out of every index that would let a
later sweep find it.

**What we do meanwhile.** Marker first, then unbind, then count it revoked (`role.py`, `identity.py`); a marker that did
not land raises `RevocationMarkerError` (`capability/revocation.py`).

**Also unstated:** whether a store failure in the revocation step outranks an earlier step's refusal (scope). py holds
the revocation verdict and answers `500`.

**Proposed edit.** -K §5.1: *"A sweep writes the marker before it removes any index of the token."*

## SA-PY-136 — SUBSCRIPTION's stored verdict (L-5): a restart re-arms a slot record anyone with `tree:put` could plant

**Status:** ✅ **RULED 2026-11-21** (A-67 §14.1): the bound is §996's declared value, not `system/tree`'s (against us, `-21-l`); load **re-decides** from the stored capability. **Built**. arch `ROUTING-2026-11-21-r-entity-core-go-THE-CORE-ROUND-ALL-EIGHT-RULED-H-10-WITHDRAWN-YOU-WERE-RIGHT-TWICE-AND-AN-ABSENT-PRINCIPAL-FAILS-OPEN-AT-GO` §7. Was: **open, routed** (same packet). Found building ext §13.1's L-5 row.

**The text.** *"A loading engine reads both, and arms no subscription without them."* It does not say to re-decide.

**Why it matters.** A record at `system/subscription/{id}` naming itself, with `disclosure: hashes` and any live
capability hash, is re-armed at restart — at go as well. py's live path arms only the handler's own write (a mark on the
emit context); load cannot, because no mark persists.

**Also unnamed by the text:** the member that holds the capability hash (py uses go's `subscriber_capability`); that the
notification's `uri` becomes optional (the `event` level needs it); and which serve bound decides disclosure — *"as
`include_payload`'s read is"* is the subscription handler's bound at go and `system/tree`'s at py.

**Proposed edit.** Re-decide disclosure at load from the stored capability, which makes the stored verdict an
optimisation rather than authority; name the member; mark `uri` optional.

## SA-PY-135 — a missing LEAF entity: TREE-WALK-VALUE-1 fails the walk, and go omits it

**Status:** ✅ **RULED 2026-11-21, against our build** (= G-20d-8): an unheld leaf at `extract`/`fetch-diff` is `502 incomplete_walk`, never omitted. **Built** at py `f51f178` (`fetch-diff` checks only a leaf it would carry, so the `502` never names an unreadable one). arch `ROUTING-2026-11-21-r-entity-core-go-THE-CORE-ROUND-ALL-EIGHT-RULED-H-10-WITHDRAWN-YOU-WERE-RIGHT-TWICE-AND-AN-ABSENT-PRINCIPAL-FAILS-OPEN-AT-GO` §7. Was: **open, routed** (same packet). Found building EXTENSION-TREE §3.8 R1.

**The text.** Appendix A `TREE-WALK-VALUE-1`: *"a withheld bucket value entity, not a link, also fails"*. R2: a node's
children are *"every bucket tuple's `value_hash` and every link"*. §6.2 says both *"`included` contains what is locally
available"* and *"included MUST contain … all data entities referenced by leaf bindings"*. go's
`CollectTrieEntitiesExcept`: *"A missing LEAF entity is still omitted."*

**What we did meanwhile** (until `f51f178`). A missing **node** was `502 incomplete_walk` everywhere; a missing **leaf
entity** was omitted in `extract` and `collect_trie_entities_except`, as go did. VALUE-1 was not ported.

**Proposed edit.** Say whether R1 reaches leaf entities, and reconcile §6.2's two sentences.

## SA-PY-134 — COMPUTE (-L first pass): an unreadable env is `not_found` in landed §4.3 and `scope_unreachable` at go

**Status:** ✅ **RULED IN OUR SHAPE 2026-11-21** (`-L` Am. 5 item 4, A-67 §14.1): our edit to *structure* taken; `scope_unreachable`; N4 within one evaluation; `content_store_access` on the principal's own authority. Already built. arch `ROUTING-2026-11-21-r-entity-core-go-THE-CORE-ROUND-ALL-EIGHT-RULED-H-10-WITHDRAWN-YOU-WERE-RIGHT-TWICE-AND-AN-ABSENT-PRINCIPAL-FAILS-OPEN-AT-GO` §7. Was: **open, routed** (same packet).

**The text.** Landed §4.3: *"if env is null: return error("not_found", …)"*. Ext §12.5's row: *"`scope_unreachable`, as
unheld"*. go answers `scope_unreachable` for the env.

**Also unruled:** N4 covers *"a closure this peer's evaluation created"* — does that span evaluations (a closure stored
and applied later in a new `EvalContext`)? And does the `content_store_access` allowance count as a read?

**And the one that decides a validator row:** -L's *Readable* includes what is *"reachable from such a binding by the
structure the operation reads (a trie under it; a version reachable from …)"*. Read for any hash reference, a caller
writes a scope naming `H(X)` at its own path and reads `X` by structure — SA-1's attack through the tree instead of
`included`. Read for tries and histories only, a caller's own scope at its own path is not readable through its
closure, and go's `v319b_scope_unreachable` (env and closure at the caller's paths, one ghost binding) answers
`not_found` instead of `scope_unreachable`. Our first build did exactly that.

**What we do meanwhile.** The env is the closure's structure and loads by the closure's road (the closure still
resolves through the placeholder `resolve`); each `kind:"entity"` binding must be supplied or readable on its own, else
`scope_unreachable`, identical to unheld — go's build. A closure from an earlier evaluation is read the same way.
`content_store_access` counts as readable.

**Proposed edit.** Say that *"the structure the operation reads"* is a trie under the binding and a version's history,
and that any other hash reference inside an entity admits nothing by itself.

## SA-PY-133 — CONTENT (-L first pass): "readable" is a tree `get` in -L, and `system/content` in core §6.3 and CONTENT §6.4.3

**Status:** ✅ **RULED 2026-11-21** — in the frame of the handler that owns the read (`-L` Am. 5 item 3). Already built. arch `ROUTING-2026-11-21-r-entity-core-go-THE-CORE-ROUND-ALL-EIGHT-RULED-H-10-WITHDRAWN-YOU-WERE-RIGHT-TWICE-AND-AN-ABSENT-PRINCIPAL-FAILS-OPEN-AT-GO` §7. Was: **open, routed** (same packet).

**The text.** -L: *"a `get` of that path by the principal would pass `check_caller_path` (§6.3)"*. Core §6.3:
*"`EXTENSION-CONTENT`'s `get` passes `system/content`, which is conformant"*. CONTENT §6.4.3's probe-only row:
*"`system/content:get` on `{namespace}/*` only | Probe by hash; retrieve content for known hashes"*. go checks the
binding only, so a leaf exclude is not honoured there.

**What we do meanwhile.** Served only when `{ns}/{hex(H)}` binds H **and** the caller passes `get` on that leaf in the
`system/content` frame. A tree-`get` reading would break §6.4.3's probe row.

## SA-PY-132 — REVISION: ext §13.1 stages `merge`'s `source_envelope`, and §4.4.4's `merge-params` declares none

**Status:** ✅ **RULED IN OUR SHAPE 2026-11-21** — REVISION `merge` has no `source_envelope` (A-67 §14.1). Not built here; nothing to remove. arch `ROUTING-2026-11-21-r-entity-core-go-THE-CORE-ROUND-ALL-EIGHT-RULED-H-10-WITHDRAWN-YOU-WERE-RIGHT-TWICE-AND-AN-ABSENT-PRINCIPAL-FAILS-OPEN-AT-GO` §7. Was: **open, routed** (same packet).

**The text.** §13.1's staging row names *"REVISION `merge`, `source_envelope`"*. Landed §4.4.4 `merge-params` has no
such field. go has one.

**What we do meanwhile.** py's REVISION `merge` has no `source_envelope`, so nothing is staged there. TREE `merge`'s
envelope is staged (`entity_handlers/tree.py`).

## SA-PY-131 — "may read the history" (-L Amendment 3 item 6) does not say whether a version needs `get` on the prefix itself

**Status:** ✅ **RULED 2026-11-21 — no**: `get` under a subtree does not admit the prefix's history (`-L` Am. 5 item 2). Its refusal is `403 capability_denied` (A-67 §15.3), **built**. arch `ROUTING-2026-11-21-r-entity-core-go-THE-CORE-ROUND-ALL-EIGHT-RULED-H-10-WITHDRAWN-YOU-WERE-RIGHT-TWICE-AND-AN-ABSENT-PRINCIPAL-FAILS-OPEN-AT-GO` §7. Was: **open, routed** (same packet).

**The text.** *"`get` over the bindings, per path"* and *"A principal whose `get` excludes `{prefix}/private/` reads
every version of the prefix except what is bound under that subtree."* go's `historyReadable` requires `get` on the
prefix path itself.

**Why it matters.** A principal with `get` only on `{prefix}/pub/*` has every version refused at both seats, although
the sentence above reads as admitting them with `pub/` visible.

**What we do meanwhile.** go's reading: `get` on the prefix itself admits the history; responder reads then serve per
path.

## SA-PY-130 — the REVISION "not held" answer has four spellings across the text and go

**Status:** ✅ **RULED 2026-11-21 — one code per object** (A-67 §14.1): `version_not_found`/`snapshot_not_found`/`base_not_found`; names keep `branch_not_found`/`tag_not_found`. ⚠ Arch's correction: `403 invalid_snapshot` was our own former answer, not landed text, and `ref_not_found` is not a landed code. **Built** (`ref_not_found` removed; `resolve` → `no_conflict`). arch `ROUTING-2026-11-21-r-entity-core-go-THE-CORE-ROUND-ALL-EIGHT-RULED-H-10-WITHDRAWN-YOU-WERE-RIGHT-TWICE-AND-AN-ABSENT-PRINCIPAL-FAILS-OPEN-AT-GO` §7. Was: **open, routed** (same packet).

**The text vs go.** Ext §3 row: *"Otherwise `404 version_not_found`"*. go answers `404 not_found` (merge, checkout,
branch, diff), **`200` with no ancestor** at `find-ancestor`, **`200` with an empty list** at `log`, and **`200` with
every hash `missing`** at `fetch-entities`, where §12.3 says *"`404`, as not held"* with no code and landed text says
`403 invalid_snapshot`.

**What we do meanwhile.** The text: `404 version_not_found` for a version (branch and tag names keep `ref_not_found`),
`404 snapshot_not_found` at `fetch-entities`, `404 base_not_found` at `fetch-diff` (`base_not_a_version` retired).

**Proposed edit.** One code per refusal, named in §3, so a validator can hold a seat to it.

## SA-PY-129 — H-12's paging cannot terminate as written: `fetch-params` has no cursor

**Status:** ✅ **RULED 2026-11-21 — `frontier`** (KEPT §3f.4), our second option not taken. **Built**, with §3g.1's *behind `since`*. arch `ROUTING-2026-11-21-r-entity-core-go-THE-CORE-ROUND-ALL-EIGHT-RULED-H-10-WITHDRAWN-YOU-WERE-RIGHT-TWICE-AND-AN-ABSENT-PRINCIPAL-FAILS-OPEN-AT-GO` §7. Was: **open, routed** (same packet; go's G-20d-2 is the same finding).

**The text.** REVISION 3.17 H-12: *"`pull` repeats `fetch`, passing the last version received, while `has_more` is
true."* Landed §4.4.6: `since` is an exclusive watermark and the walk starts at the remote head, so passing the oldest
version received answers the first page again.

**What we do meanwhile.** go's form: double `depth` each round until `has_more` is false; after 32 pages, `502
incomplete_fetch`. The responder's `has_more` now walks one past the page (it was true at exactly `depth`).

**Proposed edit.** Name a cursor in `fetch-params`, or define `has_more` against `depth` and say pull re-asks with a
larger one.

---

## SA-PY-128 — §3.6's operation summary says `revoke` "unbinds the token (if it has a known storage path)"; §6.2 says the handler "unbinds nothing"

**Status:** **open, routed** (py `ROUTING-2026-11-13-a-entity-core-go-entity-system-architecture-h-holds-only-if-revoking-a-child-is-a-token-rule-g-h-2-refuses-go-s-own-revoke-road-and-h4-misses-what-the-peer-key-signs` §12). Found while reviewing `-H`. **We follow the wrong one.**

**The text.** §3.6, the paragraph after the capability operation types: *"The `revoke` operation accepts a
`system/capability/revoke-request`; the handler unbinds the token (if it has a known storage path) and writes a
`system/capability/revocation` marker."* §6.2, *universal revocation entry point* (0.8.3.26): *"The handler writes a
revocation marker … It unbinds nothing: a storage path is an index, and a missing or rebound path is evidence of
nothing."*

**Why it matters.** §6.2 is the later and more specific statement, and §5.1's *"markers are the only revocation
authority"* agrees with it. An unbind is a removal under whatever prefix the token was bound at. For a handler grant
that is `system/capability/grants/{pattern}`, so a `revoke` of a handler grant's hash removes the grant, which `-H`'s H2
would class as a store removal.

**What we do meanwhile.** `_handle_revoke` (`entity_handlers/capability.py`) **unbinds** the storage path from
`_capability_path_for` before writing the marker, which is §3.6's reading. It is non-conformant to §6.2 and is queued to
be removed. It is not removed yet.

**Proposed edit.** Delete *"unbinds the token (if it has a known storage path) and"* from §3.6. `-H` H1 and H3 already
edit that paragraph.

## SA-PY-127 — §5.7 says an unknown `delegation_caveats` key denies the link, and its last paragraph says unknown fields are not enforced

**Status:** **open, routed** (same packet as `SA-PY-128`, §12). Found in passing while reviewing `-H`.

**The text.** §5.7's opening (0.8.3.26): *"`delegation_caveats` is restriction-bearing `[MUST]` (§2.10): an unknown key
in it denies the link, 403 `capability_denied`."* The pseudo-code agrees (`return false ; unknown caveat denies`). The
section's last paragraph: *"Unknown fields in the `delegation_caveats` block follow standard open type rules (§2.10):
preserved on forwarding, not enforced by peers that do not understand them."*

**Why it matters.** Two peers that read different paragraphs disagree on whether a chain verifies. That is a verdict
split, not a style point. Under `-H`'s H7 it gets more exposure, because third-party children carry caveats between
peers.

**What we do meanwhile.** `unreadable_caveat_container` (`entity_core/capability/delegation.py`) denies on an unknown
key at every link, leaf included, which is the `[MUST]`. Its docstring quotes the old sentence as *"Landed §5.7 said"*,
so we read it as superseded when S-13 landed. **The sentence was never deleted from §5.7. It is a survivor of the
0.8.3.26 fold, not a second rule.**

**Proposed edit.** Delete the last paragraph's *"Unknown fields … not enforced by peers that do not understand them"*
sentence, or restate it as *"an unknown key denies the link (above)"*.

## SA-PY-126 — `identity_find_authorizing` is "the default, without the ended certs", and the default returns a retirement, whose `attesting` is the quorum: so a retired key's agent certs verify through their own retirement

**Status:** **open, routed as a possible security hole** (py `ROUTING-2026-11-10-c-entity-core-go-entity-system-architecture-cut-h-is-built-at-py-every-row-passes-and-a-retirement-is-a-quorum-link-under-the-text` §3, ask `A-PY-10c-1`). Found while building cut H-6. **Built narrower than the text at py**; read from source at go, not driven there.

**The text.** §3.6:

> ```
> identity_find_authorizing(peer_hash, ctx, as_of?, admissible?) → [attestation]
>   ; the default, without the certs a recovery or retirement has ended.
>   return [a for a in ATTESTATION.default_find_authorizing(peer_hash, ctx, as_of, admissible)
>           if not identity_is_ended(a, ctx)]
> ```

§4.5 makes a retirement `attesting: quorum_id`, `attested: the retired key`. `identity_is_quorum_link` is
*"`att.attesting` is a quorum"*. §4.3 says a retirement *"does NOT confer the function … it terminates the chain dead"*,
but nothing in the procedure enforces that.

**The shape.** Q retires C (k1). An agent cert A that k1 signs afterwards: step 5 walks from A to k1, and
`default_find_authorizing(k1)` returns every live attestation whose `attested` is k1, the retirement R among them. C is
ended and drops out; R is not ended, and under §7.15 rule 1 `identity_verify_link(R)` passes (it is a correct K-of-N
statement of Q). R's `attesting` is Q, so the walk terminates **at the retirement**, and A verifies. Under §7.14 item 5
ROLE recognition is this walk, so A's agent is also recognized at Q's agents.

**How py reads it.** py's `_identity_find_authorizing` took `identity-cert` only until cut H, which hid this and also
hid every handoff and recovery key (the H-4 defect). It now takes the kinds that confer a function: `identity-cert`,
`identity-rotation-handoff`, `identity-rotation-recovery`. A retirement confers nothing, so it authorizes nothing here.

**At go**, from source (`identityFindAuthorizing`, `ext/identity/lifecycle.go`, read at `157bc7f`): the default plus
`v.link` and `!targetEnded`, with no kind filter. The retirement looks as if it passes both. Not driven.

**The question:** is a link in step 5's walk required to confer a function on its `attested`
(`identity_confers_function`)? py reads §4.3's *"terminates the chain dead"* as yes.

---

## SA-PY-125 — ROLE's recognition decides "is this key a controller under `trusts_quorum`" by finding certs that *target* the key, a key that holds by handoff has none, and §7.12 rule 2's list of readers doesn't name ROLE

**Status:** ✅ **RULED and BUILT (cut H-4, py `d509664`).** Repair set §7.14 item 5: ROLE's recognition is
`identity_verify_cert`, and is not a §7.12 reader. An agent cert is recognized when it verifies by a chain whose quorum
link is `trusts_quorum` or a held contacts entry's quorum (§7.15 rule 3). Built as `identity_recognizes_agent_cert`;
ROLE's own walk is deleted. Building it found a second instance one layer down: step 5's candidates were
`identity-cert` only (see `SA-PY-126`).
_Was: open, routed (py `ROUTING-2026-11-10-b-entity-core-go-entity-system-architecture-cut-g-is-built-at-py-all-seven-rows-pass-our-cut-f-premise-was-false-and-role-recognition-is-a-sixth-reader` §5, ask `A-PY-10b-1`)._

**The text.** Repair set §7.12 rule 2: *"Every reader whose subject is 'who holds F under Q now' reads that set, and no
other."* It then lists five readers: phase 2, §6.3's arrival effects, `walk_cert_chain_to_current_controller`,
`resolve_controller_for_grants` and `identity_anchor_for`'s certified check.

**The shape.** py's `recognize_identity_cert` (`role_policy.py`) handles ROLE §4.7's `identity_required`. It takes a
connecting peer's live agent cert, reads the controller key from that cert's `attesting`, and then calls
`_walk_to_trusted_controller`, which looks for controller certs **targeting** that key whose `attesting` is
`trusts_quorum`. After a handoff k1 → k2, no cert targets k2. So an agent cert k2 signs is not recognized, while agents
k1 signed still are. Read from source, not driven. This is §7.12's defect in a reader that rule 2 does not name.

**The question:** is ROLE's recognition a reader whose subject is *"who holds controller under Q now"*? If it is, it
reads the holders' road keys, as configure's binding check does. If it is not, ROLE's text should say why a handoff
does not move recognition.

---

## SA-PY-124 — repair set §7.11 rule 1 mints *"on every road"* for what phase 2 enumerates, phase 2 enumerates a handoff, and no seat mints on a handoff's arrival

**Status:** ✅ **RULED 2026-11-10, built in cut G** (arch `ROUTING-2026-11-10-a-entity-core-go-entity-core-keystone-cut-f-is-closed-a-handoff-moves-the-function-and-cut-g-is-the-last-identity-cut` §2, repair set §7.12): **a handoff moves the function.** A handoff's arrival and its local create mint for the new key and mark the old key's caps. Routed as `A-PY-10a-1`; found while building cut F.
⛔ **The premise below was false, at this seat too.** *"Phase 2 enumerates it and `configure` mints for the handed-to key"* never held: phase 2 called `find_attestations_by(trusts_quorum)`, and a handoff's `attesting` is a key, so no handoff was ever a candidate. **Measured** by `tests/integration/test_identity_r81_cut_g.py::TestR81ConfigureAfterAHandoff::test_mints_for_the_new_key_only`, which fails on the cut F build: configure minted for the old key only. Corrected in py `ROUTING-2026-11-10-b-entity-core-go-entity-system-architecture-cut-g-is-built-at-py-all-seven-rows-pass-our-cut-f-premise-was-false-and-role-recognition-is-a-sixth-reader` §4. *We reasoned from `identity_confers_function` (which does match a handoff) and never asked whether the index lookup in front of it could return one.*

**The text.** §7.11 rule 1: *"`configure` and an arrival mint for a key exactly when §6.0a phase 2 enumerates a statement
conferring `controller` on it under `trusts_quorum`: a top-level controller cert, **or a recovery of one** … Phase 2's walk
enumerates controller-conferring statements, not only identity certs."* §6.3 dispatches
`(identity-rotation-handoff, *) → handle_dual_sig_handoff`, with no cap effect.

**The shape.** A handoff confers `controller` (`identity_confers_function`), so phase 2 enumerates it and `configure`
mints for the handed-to key. A handoff that arrives mints nothing, so that key gets its cap at the next configure. Read
from source at this seat and at go, not driven.

**The question:** does rule 1 name only the two kinds it lists, or does a handoff's §6.3 row gain
`maybe_issue_local_controller_cap`? Either is a one-line change here.

---

## SA-PY-123 — a controller cap the peer mints as its own act has no link and no expiry, so a later own-act `configure` that narrows `controller_grants` never narrows a controller already holding the wider cap

**Status:** ✅ **RULED — nothing to build** (arch `ROUTING-2026-11-09-c-entity-core-go-entity-core-keystone-identity-3-13-is-folded-py-mints-a-foreign-quorum-s-controller-a-cap-and-cut-f-is-two-rules` §2, `A-G-09j-3`, landed in IDENTITY 3.13 §6.0e). An own-act narrowing is
CAP-4 (core §6.2): *"A complete withdrawal is the policy write plus `revoke`"*. A configure withdraws nothing already
granted, whether it narrows the grants or moves the anchor, and the §7.9 index is what makes the wider cap nameable for
that `revoke`. Neither smallest edit below was taken. Was: **open, routed** (py `ROUTING-2026-11-09-b-entity-core-go-entity-system-architecture-cut-e-is-built-at-py-both-one-millisecond-edges-were-live-here-and-configure-revokes-caps-the-text-says-stay-live` §3.3, to arch, ask `A-PY-09b-2`). Found building cut E's E-2, while reading
what the index names.

**The text.** Repair set §7.9 rule 3: *"Replacing `peer_config` revokes nothing by itself … A cap the replaced record
minted ends with its own link, its controller, or its `expires_at`."* §7.6 rule 2: the peer's own act carries no
`minted_under` and no `expires_at`.

**The shape.** The startup ceremony configures G_wide, and controller C holds K_wide. A later own-act configure writes
G_narrow, and C gets K_narrow. K_wide has no link to end and no expiry, so it lasts until C is revoked or retired. For a
caller-requested record the same narrowing ends with the caller's link (CAP-4's model, accepted in §7.9). The own act
has no such end.

**The question:** what ends an own-act controller cap whose terms a later own-act record no longer grants? **Two
smallest edits, each with a cost:** *"an own-act `configure` marks the `own` caps whose terms it no longer grants"*
(replace-revokes, limited to the one shape with no other end), or the record's hash on the cap (the member §7.9
declined).

---

## SA-PY-122 — this seat's `configure` revokes the slot cap of any controller not live under the new anchor, which no landed text asks for and which repair set §8.2 says does not happen

**Status:** ✅ **RULED AND BUILT — the reconcile is deleted** (arch `ROUTING-2026-11-09-c-entity-core-go-entity-core-keystone-identity-3-13-is-folded-py-mints-a-foreign-quorum-s-controller-a-cap-and-cut-f-is-two-rules` §2, `A-G-09j-1`: *"Rule 3
decides"*; the anchor move of §8.2 closes with it). Removed in cut F, in the same change as §7.10's expiry bound, so this
seat is never without a bound on an expired controller's cap. Two rows that asserted it are restated to the rule. Was:
**open, routed** (py `ROUTING-2026-11-09-b-entity-core-go-entity-system-architecture-cut-e-is-built-at-py-both-one-millisecond-edges-were-live-here-and-configure-revokes-caps-the-text-says-stay-live` §3.2, to arch, ask `A-PY-09b-1`). Found building cut E's E-2.

**The text.** §6.0a's phases revoke nothing. Repair set §7.9 rule 3: a configure *"revokes nothing by itself"*. §8.2:
*"A configure that moves `trusts_quorum` leaves the old quorum's controller caps live … That is landed behaviour."*

**What this seat does.** `_reconcile_stale_peer_to_controller_caps` runs in phase 4. For each slot whose controller is
not in phase 2's live set, it unbinds the slot and writes a marker. Its docstring cites *"IDENTITY §6 + P-10"*, and
neither names a revocation. go has no such step. So §8.2's *"landed behaviour"* is true at go and false here, and false
inconsistently: only the latest cap per old controller (its slot) is revoked, and any earlier indexed caps for it stay
live. The same happens for a controller whose cert merely expired or was superseded.

**The question:** does `configure` revoke any cap? If not, this seat deletes the reconcile. If it does, that is the
§8.2 rule's precursor, and it reads the index like §6.4.

---

## SA-PY-121 — repair set §7.7's `identity_verify_link` is *"steps 1–4, and nothing else"*, and this seat's verifier asks §9.2's confinement question of each link

**Status:** **✅ ruled 2026-11-09 in our shape** (arch `ROUTING-2026-11-09-b-entity-core-go-cut-d-is-closed-the-core-is-at-0-8-3-32-the-four-asks-are-ruled-and-cut-e-is-the-last-identity-cut`
§2.3; repair set §7.7 rule 2, *Step 4a*): §9.2 becomes step 4a of `identity_verify_cert`, and `identity_verify_link` is
the verifier without step 5. Nothing to build here; go's row `identity_r77_step_4a_*` passes at this seat's cut E build. Was: **open,
routed** (py `ROUTING-2026-11-09-a-entity-core-go-entity-system-architecture-cut-d-is-built-at-py-the-mutual-pair-was-a-recursion-error-here-the-path-guess-had-three-runtime-dependents-and-a-replaced-records-caps-escape-the-cascade` §4.1, to arch). Found building cut D's D-1. **Built here the
stricter way**: a link passes steps 1–4 *and* §9.2's confinement, so nothing a full verify of each link refused before
D-1 is admitted after it.

**The text.** §7.7 rule 2: *"Every link `chain[1:]` passes steps 1–4 in full"*, and the new helper is *"steps 1–4 of
`identity_verify_cert` applied to `link`, and nothing else."* §3.6's pseudocode has no confinement step: repair set §7.1
places §9.2 as *"a reader **MUST** refuse an attestation under `system/identity/public/` whose entitled signers include a
key in the set"* — a refusal of a statement, not one of the five steps.

**What this seat does, and why it differs.** Here confinement is part of `identity_verify_cert`'s verdict, after step 4
(the reader's verdict: one answer for a local create, an arrival and an invoked `process_attestation`). Until D-1 every
link was verified in full, so every link was asked. go keeps confinement **outside** `IdentityVerifyCert` and never asked
it of a link. Read literally, *"nothing else"* drops it for links here.

**Where the two readings give different verdicts.** A confined statement can stay bound: item 52's local create answers
`400` and **keeps the binding**. A cert below it then has a chain through a statement this reader refuses. At go that
chain verifies; here it does not. Not driven at either seat.

**The question:** is a link of a walked chain asked §9.2's question? Either *"nothing else"* is about the walk (rule 1)
and a link is still refused if this reader refuses it as a statement, or a confined-but-bound statement may authorize the
chain below it. **The smallest edit:** add to rule 2 *"and a link this reader refuses under §9.2 fails the chain"*, or
state the opposite.

---

## SA-PY-120 — REVISION §6.1 writes `/`'s required excludes root-relative, §2.4 makes a `/` prefix's paths peer-qualified, and this seat's two engines read them in different frames

**Status:** **ruled 2026-11-07, built** — H-6 (REVISION 3.17 proposal DRAFT 3 §3b; arch
`ROUTING-2026-11-07-b-…` §2 Q2): the required set is five subtrees of the **local
namespace**, judged by `glob_match` on the prefix-relative subject, with one subject for
validator, builder and dispatch. So under `/` the covering forms are
`{local}/system/history/*`, `{local}/system/*`, `{local}/*` or `*`, and `system/*` covers
nothing. **The builder was right; the validator and the dispatch gate moved.** Built as cut
B's B-4′, rows in `tests/unit/test_revision_required_excludes_are_judged_in_the_prefix_frame.py`.

**Was:** **open, and it is a live inconsistency HERE, not only a text question.** Found
by T8's row-8 build (2026-11-07), deliberately not changed in that commit because the fix
moves version-root hashes and the text does not say which frame is right.

**The text.** §6.1 tells a `/` prefix to exclude `system/revision/*` (and the other four),
written relative to this peer's root. §2.4 resolves a peer-relative path to absolute, and
under a `/` prefix the path relative to the prefix is `{peer_id}/system/…`, not `system/…`.

**What this seat does.** The validator and the auto-version write gate treat `/` as the
local root, so `system/history/*` excludes `system/history/…` from **firing**.
`compute_versioned_bindings` normalizes `/` to the universal namespace, so the trie filter
sees `{local}/system/history/…` and a `system/*`-style exclude filters **nothing** from the
version root a `/` config emits. Same config, two frames: the write does not fire a version,
and the next version that does fire still carries the excluded subtree.

**The question:** under a `/` prefix, are §6.1's required excludes root-relative (and
`compute_versioned_bindings` is wrong), or peer-qualified (and §6.1's own list is wrong for
`/`)? Whichever it is, both engines here move together, and the version-root hash for a `/`
config changes.

---

## SA-PY-119 — IDENTITY §6.0a gives `configure`'s controller cap a `parent`, and core rule 3's `minted_under` makes any such mint unpresentable

**Status:** **ruled 2026-11-07, built** — repair set §7.6 (arch
`ROUTING-2026-11-07-b-…` §2 Q1): `peer_config` carries `minted_under` and `expires_at`, the
controller cap carries neither link and expires no later than the record, and every mint that
reads the record refuses on a dead link, §6.3's arrival mint included. Built as cut B's B-7;
rows in `tests/integration/test_identity_r76_configure_is_a_stored_record.py`. The text below
is the question as filed.

**Was:** **open — we believe it is arch's already-open §3 item; filed so this seat's
interim is traceable.** go reads it the same way and builds the same interim (go
`ext/identity/configure.go` `handleConfigure`: *"whether rules 2 and 3 reach the extension
mints is arch's open §3 item, so go builds rule 1 here"*).

**The text.** EXTENSION-IDENTITY §6.0a issue_local_caps (v3.11): a caller-requested
`configure` mints within the presented capability, and *"each cap carries `expires_at` no
later than the presented capability's and records its content hash as `parent`."* Core §6.2
*Mints at a caller's request* rule 3, after C-10, records that hash as **`minted_under`**, and
§6.5's chain step refuses **any presented chain a link of which carries `minted_under`**
(`403 capability_denied`): *"A grant minted at a caller's request is the minting peer's stored
authority, never a bearer credential."*

**Why neither spelling can be built.** The local-peer→controller cap **is** a bearer
credential: the controller presents it. Stamped `parent`, it fails chain linkage (its granter
is this peer, the parent's grantee is the configurer). Stamped `minted_under`, it is refused at
every use. Rule 2 (`expires_at`) alone is buildable, but builds a cap that dies with the
configurer's token, which §6.0a's later re-mints at arrival (`_apply_acceptance`, from the
persisted `controller_grants`) would not share — so it is not a rule to build half of.

**What we built in the meantime:** rule 1 only (I-2) — `controller_grants` ⊆ the presented
capability, §5.5a surface 4's frames, `403 scope_exceeds_authority` and no cap issued.
`identity.handle_configure`; rows `TestConfigureIsBoundedByItsCaller`.

**The question:** does §6.0a's rule 2/3 sentence predate C-10 and fall away for a bearer
mint, or does the controller cap need a different revocation link?

---

## SA-PY-118 — R-5 makes a `tree:put` an arrival, and the cohort now splits on whether an arrival's keeper runs there

**Status:** ✅ **RULED our way, 2026-11-06** (arch `ROUTING-2026-11-06-a-entity-core-go-entity-core-keystone-the-core-fold-is-in-0-8-3-31-and-eighteen-extensions-every-reading-is-ruled-and-identity-s-revision-has-its-index`
§3: *"a `put` arrival keeps its carried entitled signatures: RULED keep … rust changes"*; text
owed to the repair set §7.3). Nothing to change here. Was: **open, and we are the seat on
the other side of it.** `entity-core-rust` filed
the same question as `A-R38-3` (rust `ROUTING-2026-11-05-d` §4) and took the **opposite**
interim. Both readings are built and both are measurable from outside, so this is a real
divergence and not two phrasings. Routed in py `ROUTING-2026-11-05-b`.

**The composition.** Repair set §7.3 (R-5) makes a remote `system/tree:put` of an
identity-context attestation an **arrival**, judged like any other. Companion items 22 and 34
say a synced statement's **entitled signers' signatures are kept by the side that receives
it** — stated for the sync path, which until now meant `merge`. Post-`0.8.3.30` C §2 item 3
says *"carrying persists nothing, without exception."*

So: does the keeper run on a `put` that is now an arrival?

| | reading | consequence |
|---|---|---|
| **py** (built) | **yes.** R-5 makes `put` an arrival, and an arrival's signatures are kept | a K-of-N cert `put` with its signatures carried is **kept** |
| **rust** (built) | **no.** C item 3 names `put` and says *without exception* | the same bytes, same carriage, are **unbound** |

**Why we read it our way.** C item 3 struck IDENTITY §6.2's **dispatcher-level** signature
ingestion, and its own stated reason is about *that* mechanism: *"auto-binding wrote at paths
the caller's capability does not cover … A `put` of the same bytes is bounded by the
capability that admits it; auto-binding had no capability behind it at all."* C item 3 treats
a `put` as the **legitimate alternative** to auto-binding, not as an operation forbidden from
persisting. And the keeper is not auto-binding: its *who* is only the signers the statement's
own type entitles, which the caller does not choose, and its *what* is only signatures over
the statement the write binds. That is exactly the bound C item 3's objection asks for.

**The thing that makes rust's interim hard to live with**, and it is rust's own observation:
without the keeper, **the same bytes with the same carriage are kept via `merge` and unbound
via `put`.** R-5 exists to stop `put` being a path where a rule does not run; built rust's
way, it makes `put` a path where a *correct* statement is refused. Every other finding in this
arc has been removing exactly that.

**Built as:** the keeper runs, through the one body `merge` uses (`_keep_and_converge`), and
runs **before** the convergence for the same reason it does on `merge` — the convergence reads
the §3.5 pointer the keeper writes. Row:
`test_companion_draft18_identity.py::TestARemotePutIsAnArrival::test_a_signed_cert_put_remotely_stays_bound`,
which is the control for the unbind arm and would invert under rust's reading.

**What would close it:** one sentence saying whether an arrival's keeper is scoped to `merge`
or to *an arrival*. ⚠ **Whoever is wrong has a row that inverts, so this is cheap to settle
and expensive to leave** — go's R-5 row decides it the moment it puts a K-of-N cert with only
carried signatures, and neither of us would be able to tell a ruling from a coincidence.

---

## SA-PY-117 — item 55 binds `old_handle`'s VALUE and §4.3 makes the field optional, and reading the binding as a presence requirement refused a correct recovery

**Status:** **not filed as a question — this was OUR defect, and the text is unambiguous
once both sentences are read together.** Logged because the misreading has a shape worth
keeping, and because the composition is one a clean-room implementer will hit again.
Built and green; go's `P-G-05f-2` is the row.

**The two sentences.** Companion item 55 binds the value:

> `old_handle` MUST equal `target_cert.attested` — the key that now holds the function, so a
> handoff of a handoff and a recovery of a handoff both bind.

`EXTENSION-IDENTITY` §4.3's field table decides presence:

> `properties.old_handle` (when target is handle-bearing): prior handle hash (REQUIRED for
> `identity-rotation-recovery` on handle-bearing certs; **OPTIONAL for others**)

**What we built, wrongly.** `lifecycle_applies` read item 55 as *the field is there and it
equals*, unconditionally. So a recovery of a **non**-handle-bearing cert — an internal
controller cert, the four-key shape's normal case — was refused
`old_handle_is_not_the_targets_attested` against `None`. Measured from outside as go's
`identity_d17_a_recovery_created_with_its_signature_carried_is_200`: `400` here, `200` at go
and rust. ⛔ **Its control passed**, which is what made it look like a defect somewhere else
entirely: a controller cert created the same way answered `200`, so the request shape and the
keeper were both exonerated, and the first trace went to the quorum resolver because the
log line next to the `400` was *"member slot … voided by its own resolution."*

**Built as:** `old_handle` is checked when present, REQUIRED only when the target is
handle-bearing (item 60), and a recovery that names no handle answers to item 55's **first**
bullet alone — the reader's own `trusts_quorum`, read unconditionally. There is no contacts
entry for a statement that names no handle, so §9.4's cached-publish check has nothing to
read and does not apply. That is go's `lifecycleApplies` fall-through, read at source.

**The shape worth keeping: a MUST on a value is not a MUST on presence.** Three of this
round's five findings are compositions of two sentences in different documents, and this one
is the cheapest to get wrong — the binding sentence reads like a complete rule, and it is,
for the case it is about.

---

## SA-PY-116 — §9.2 and the repair set's §7.4 both govern an arriving revocation, and whether confinement applies to one is unruled

**Status:** ✅ **RULED, 2026-11-06 — a revocation is exempt from §9.2** (arch `ROUTING-2026-11-06-a-…` §3: *"Refusing a removal fails open … All three seats already build it"*). Nothing to change. Was: **open, following go.** go built the exemption and asked arch to confirm it
(go `ROUTING-2026-11-05-i` §4a, relayed in `-h` §5); we build it the same way so the cohort
does not split while the question is open, and this entry is what stops that choice from
reading as settled.

**The composition.** Repair set §7.1 scopes §9.2 to *"refuse an attestation under
`system/identity/public/` whose entitled signers include a key in the set."* Repair set §7.4
(R-6) says an arriving **revocation** is kept bound until it verifies, because *"unbinding
fails closed for a statement that grants and fails open for one that removes."*

A revocation under `public/` signed by a confined controller is in both rules' scope, and they
point opposite ways. Refusing it is the §9.2 answer and is **fail-open**: a revocation this
reader discards is a certificate that stays live. Keeping it is the §7.4 answer and lets a
confined key's signature have an effect under `public/`, which is the thing §9.2 exists to
stop — but the only effect it can have is *removal*, which is the direction confinement does
not need to defend.

**Built as:** a revocation is exempt from §9.2. The reason is §7.4's own, one step further:
confinement refuses so that a compromised operational key cannot *speak as* the identity, and
a revocation does not speak for anyone — it withdraws. go's reading, built identically here.

**The second half, which is ENCRYPTION's and not ours to answer.** go reports
(`-05-i` §4a) that `EXTENSION-ENCRYPTION` lets a **sub-controller** sign a public encryption
certificate, which §9.2 as ruled forbids — so a sub-controller could never publish a key
contacts can encrypt to. We have not built either way and have no encryption rows that reach
it. Flagged here so the question has a second filer rather than only go's.

---

## SA-PY-115 — §5.3 gives a lifecycle event its target's tier, and a rotation has no tier of its own, so a recovery of a handoff has no path

**Status:** **filed 2026-11-05**, routed in the DRAFT 17 packet, **as a concurrence**: go
reached it first and independently (`ROUTING-2026-11-05-d` §2, shape 3) and is sending it to
arch as a reading. Built here the same way go built it.

**The gap.** `EXTENSION-IDENTITY` §5.3 decides a storage path from the attestation's own
`properties`, and a lifecycle event takes **its target's** tier. A rotation's properties are
`{kind, target_cert, old_handle?}` — there is **no `mode`**. So when the target is itself a
rotation, the rule has nothing to read: *a recovery of a handoff resolves to no path.* At this
seat `create_attestation` answered `400` for it, with nothing in the message to say the tier
was the problem; go's `same_tier_path` hit the same wall. **§5.3 is silent, and the silence is
reachable from a documented flow** — a key is handed off, and then the quorum recovers the
result.

**Built as:** follow the rotation chain through `target_cert` until a statement with a `mode`
is reached, and take that cert's tier, bounded at 16 hops. A chain that ends in anything other
than a cert resolves to **nothing** rather than to a default, because guessing a tier binds an
identity statement into an audience nobody chose. Rows:
`TestARecoveryOfAHandoffHasAPath`, with the fail-closed control.

**What would close it in the text:** one sentence in §5.3 — *a lifecycle event whose target is
itself a lifecycle event takes the tier of the cert its chain terminates at.* Two seats now
implement that reading; neither had text for it.

---

## SA-PY-114 — §6.3 calls `process_attestation` the convergence point *"regardless of source"*, and at this seat only the invoked source reached it

**Status:** **filed and BUILT 2026-11-05**, routed in the DRAFT 17 packet. It began as a
documentation finding and became this round's largest build inside one session, because go's
gate answered it before the packet was written.

⛔⛔ **It is not a hygiene gap. It was a live takeover hole, and go's two-peer rows measured
it.** Five rows red at this seat on the first run: four with *"the identity's publish, signed
by its quorum and its handle, did not seed the reader's entry for the handle … every other
verdict in this row reads that entry"*, and one as a **fail-OPEN** — *"Q′'s recovery of h, a
handle Q′ certified without h's signature, was applied at a contact with no entry for h."*
That is a party taking a handle it does not own, which is exactly what arch narrowed the
two-peer rule to four items to prevent folding unseen.

**What is built.** `converge_arriving_attestations` (`identity.py`), called from
`_handle_merge` **after** the merge's keeper, over the whole bind set:

- phase 1 on each arriving identity-context attestation, phase 2a's **unbind** on failure,
  phase 2b's side effects on success — the publish seeding, the handle move, the caps;
- **one body with the invoked operation** (`_converge(..., arrival=…)`), so phase 2a's scope
  is an argument rather than two implementations that drift;
- the frame re-set to IDENTITY's own, because a convergence running under `system/tree`'s
  grant would author identity's side effects on the authority of whoever sent the merge;
- the path filter covering the **quorum event subtree** as well as the cert tiers — a filter
  written from the handler's name alone covers `system/identity/**/cert/` and silently drops
  the publishes, which is four of the five rows.

⚠ **The order is the mechanism, twice.** After the keeper, because the keeper is what puts a
carried signature at the §3.5 pointer the verifier reads — converging inside the bind loop
refuses every correctly signed arrival and then unbinds it. And over the whole bind set, which
is item 42's *"the order one write binds in MUST NOT change what is kept"* extended to what is
judged.

⚠ **Scope, stated rather than assumed:** the sync surface, which is `system/tree`'s writes.
§6.3 also names L0 and `envelope.included`; a bootstrap or an L0 write is this peer's own
operator and item 52's *keep the binding* reasoning covers it. **A remote `system/tree:put` of
a single cert is the residue** — narrower than the hole, same shape — and it is named here
rather than built, because `put` binds one path with no keeper step and the convergence's
ordering guarantee is the merge's.

**The gap.** `EXTENSION-IDENTITY` §6.3 makes `process_attestation` the convergence point for
*"any identity-context attestation entering the local tree at the named subtrees (regardless
of source — sync, local create, L0, `envelope.included`)"*, and phase 2a's fail-closed unbind
is the arrival half of it. At this seat `identity_verify_cert` has **exactly two call sites**:
`_handle_attestation_write` (the local create) and `handle_process_attestation` (the invoked
operation). There is no third. An identity-context attestation that arrives by
`system/tree:merge` binds, is never judged, and is never unbound.

**How it surfaced, which is the part worth keeping.** Item 59 (`SA-PY-112`) correctly removes
the unbind from the invoked operation. Before that ruling the unbind existed and was reachable
— but **only when some caller invoked the operation over an arrived path**, which is the cohort
harness's own flow and not an arrival hook. So removing it left `_fail_closed_unbind` with no
caller at all, and **that orphan is what made the absence visible.** Nothing else in the tree
said so: every local row passed, `make test` passed, and the previous round's cohort gate
passed. The gate written for the orphan class
(`TestNoPrivateHelperOutlivesItsLastCaller`) then found a **second** orphan on its first run,
left behind by the previous round's own item-59 build.

⛔ **A requirement whose sources are a list in prose gets implemented source by source, and
nothing counts the list.** §6.3 names four; two were built. That is the same class as go's
*"two comments claimed it was validated via §9.4 fail-closed"* and our own half-built §9.4 —
and it is the third time this companion has turned it up.

**go has the other shape, and that is the evidence this is ours and not the text's.**
`ext/identity/sync_hook.go`'s `OnTreeChange` is the arrival site: it filters to the §5.1
cert-bearing paths, skips the ops a local write names (`isInternalProcessAttestationOp` —
`attestation-create`, `-supersede`, `-revoke`, the rollbacks), runs `IdentityVerifyCert` and
`li.Remove(barePath)` on failure, and then runs `lifecycleApplies` and `followHandle`. So go
could narrow phase 2a to arrivals **and keep it**, because go had somewhere to keep it.

**Where the build differs from go's, deliberately.** go hangs its convergence off a
tree-change hook (`OnTreeChange`) and discriminates with an **operation blocklist**
(`isInternalProcessAttestationOp`). This seat calls it from `_handle_merge` directly and
discriminates on **who wrote** the binding: identity's own writes carry
`handler_pattern = system/identity` and are never arrivals. The blocklist is the fragile half
of go's shape — a new local operation is an arrival until someone remembers to add it — and
the call site is what lets this seat put the convergence after the keeper, which go needs a
second hook (`KeepBeforeBind`) to achieve. **Neither is better in the abstract**; the ordering
constraint is what decides it, and ours is a keeper that runs once over the whole bind set.

**What we are asking.** Nothing of the text. This was a build gap at one seat, and it is now
closed. It is recorded here because the *class* is the finding: §6.3's **sources** were never
enumerated against our call sites, so two of four were implemented and the measurement that
would have shown it did not exist until arch wrote the two-peer rule. It sits beside go's §9.2
absence and go's two unwired dispatch ids — all three the same shape, a requirement whose site
no instrument at the owning seat was looking for.

---

## SA-PY-113 — `EXTENSION-ATTESTATION` §6.3 makes the revoker a `:revoke` param, no implementation sends it, and once item 52 made the authoring operation verify what it authors the inference became load-bearing

**Status:** **RULED 2026-11-05 — deferred to IDENTITY's next revision**, together with go's own
§4 filing on what `revoke_attestation` names and who it authors as (arch `ROUTING-2026-11-05-a`
§3). **Nobody changes `revoke_attestation` this round.** The entry there covers path-or-params,
the revoker, and our option-3 row comparing the authored `revocation_hash` to the hash the
caller signed.

⭐ **And the filing produced a correction in our favour that we had not asked for.** go's
`-11-05-a` §3 pointed at our second inference branch — the target's own `attesting` — as
*"authoring a revocation item 56 says this reader does not count."* arch checked it against
the text: a revocation whose `attesting` equals the target's is `EXTENSION-ATTESTATION` §4.3's
**self-revocation**, and item 56's *Unchanged* bullet leaves self-revocation alone. **The
branch stays, and go withdrew the pointer** (its `G-C-41`). Nothing changed here; the record
is the point, because a pointer accepted without checking is how a correct branch gets deleted.

⚠ **arch also found a pre-existing split while ruling this, and it is not ours.** go and rust
both author every `revoke_attestation` under the reader's anchor quorum, so IDENTITY §13.4's
own documented flow — the user revoking a stolen agent's cert with `K_ctrl` from the phone,
*"local-only, without quorum involvement"* — answers `400` at both: `K_ctrl`'s signature is
over a revocation authored under Q. It refuses a documented flow and hands nothing over, so it
goes on the same list.

Built both ways: the param is read where a caller sends it (nobody does yet), and inferred
otherwise — anchor quorum first, the target's own `attesting` second, choosing whichever the
carried signatures verify for. Pinned by
`tests/integration/test_companion_draft16_identity.py::TestTheAuthoredRevocationIsTheSpecsShape`.

§6.3 is explicit: *"**Params:** `{target_hash: hash, reason?: string, attesting: hash}`"*, and
its equivalence spells the authored entity out with `attesting: <revoker peer hash>`. **So the
revoker is the caller's to name.**

**No implementation sends it.** `entity-core-go`'s identity client builds
`IdentityRevokeAttestationRequestData{TargetHash, Reason}` and uses its `revoker` argument
**client-side only** — to reconstruct the revocation it *expects* the peer to author, so it
can sign that hash and carry the signature. This seat ignored the field entirely and authored
a self-revocation unconditionally, so **an authority revocation under the identity's quorum
was unreachable at this peer** — the case companion item 56 is entirely about.

### Why this stopped being cosmetic

Before item 52, `revoke_attestation` authored an unsigned revocation and returned its hash for
the caller to sign afterwards, so whose statement it was did not have to be agreed in advance.
**Item 52 makes the operation verify what it authors**, and a signature is over a hash — so
the peer and the caller must now agree on **the exact entity**, including its `attesting`,
before the call. An inference is load-bearing for a security-relevant operation, and three
seats are inferring independently.

### The second half, which is a conformance defect of ours and worth the cohort knowing

Our authored revocation carried an extra `properties.target_cert`. §4.4 gives the shape as a
literal — `properties: {kind: "revocation", reason: "..."}` — and the target is `attested`.
The extra field changed the content hash, so **every signature a conforming caller computed
was over a hash we never authored**, and it was undetectable from inside this repo because
every local fixture built the revocation the same wrong way the handler did. It cost **eight
rows in one cohort run**, five of them *downstream* readers that correctly reported a live
certificate because the revocation was never bound.

### What upstream could rule

1. **Nothing is owed of the text; the clients are behind it.** Then it is worth saying so to
   the cohort, because a peer cannot comply with a param no caller sends and the resulting
   inference is where three seats will diverge next.
2. **Rule the inference** for a caller that omits `attesting`: we would propose *the reader's
   own anchor quorum for the target (item 55's table), else the target's `attesting`*, which
   is the two parties §3.6 recognises in the order that makes the revocation count at other
   readers.
3. **A check-set row pinning the authored entity**, which is the cheapest of the three and
   catches the class rather than the instance: *a caller signs §4.4's literal, carries it, and
   `:revoke` answers `200` with `revocation_hash` equal to the hash the caller signed.* Our
   own suite had no such row until this round, and that absence is exactly why a
   non-conformant field survived.

**(3) regardless of the rest.** A vector that compares the authored hash to the caller's is
the only instrument that can see this class, and it would have caught us at any point in the
last several rounds.

---

## SA-PY-112 — item 59 makes the path-only request the normal shape, which makes `process_attestation`-as-an-operation a third case for §6.3 phase 2a, and item 52 ruled only two

**Status:** **RULED 2026-11-05 — option 1, *unbind on arrival only*** (arch
`ROUTING-2026-11-05-a` §1–§2, companion item 59; relayed as go's `P-G-05a-1`). **Built**: the
invoked operation answers `400 attestation_not_verified` and removes nothing, on all three of
its arms. §6.3 scopes phase 2a to *"a binding that a sync or other non-local path produces"*,
and a path a caller names is already bound — by an arrival that passed phase 1, or by a local
create item 52 keeps — so removing it is a write the `process_attestation` grant does not give.

⭐ **It was live at all three seats, and the filing is what found it.** Nothing measured it
until two items were read together: item 52 keeps a failed create's binding *for its
signatures*, and item 59 makes *invoke the op over a path* the normal request. Composed, they
say any caller holding `process_attestation` deletes another caller's kept attestation by
asking about it — an authorization hole reached through an operation that reads. go then
measured it at go before fixing it (`1b94e10`); rust's `ops/process_attestation.rs` had the
same shape.

**The rows, and the one that flipped.**
`test_the_entity_at_the_path_decides_not_the_one_in_params` asserted the unbind and now
asserts the binding survives — the inversion arch named. Added:
`TestAnInvokedProcessAttestationUnbindsNothing`, which is arch §4's row whole, with item 52's
local create as the control and the `200`-once-the-signature-is-kept half that stops a
refuse-everything peer from passing. `test_identity_v32.py`'s `TestProcessAttestationFailClosed`
row is renamed and inverted; its old fixture comment said *"simulating cross-peer arrival"* of
an entity it bound in-process, **which is exactly the conflation the ruling separates**.
Mutation-checked: with the unbind restored, all four rows go red.

⚠ **And the fix left a MUST with no implementer here — see `SA-PY-114`.**

Item 52 rules two cases for a statement that does not verify, and they differ in what happens
to the binding:

- **a local create** keeps its binding (§6.3 phase 2a, *"MUST return the validation error to
  the caller without unbinding the entity"*) and answers `400 attestation_not_verified`;
- **a cross-peer arrival** *"has no caller and is unbound as phase 2a says, with no code on
  any wire."*

**Item 59 creates a third case and does not name it.** `process_attestation`'s request is now
*"the attestation's stored path"* and nothing else — so the ordinary way a caller asks this
peer to process an attestation is an **invoked operation over a path**, which has a caller
(so it is not the arrival case) and did not create the entity (so it is not the create case).

### Why the answer matters, and which way we read it

We unbind, because §6.3's fail-closed rule is what the arrival case is for and a synced
attestation is the common reason this operation is invoked. But the invoked form has a
property the arrival form does not: **a caller chooses when to ask.** So:

> an attestation that is legitimately bound and verifies today, whose signature has not
> arrived yet or whose quorum's update has not, does not verify *now* — and a caller who
> invokes `process_attestation` on its path at that moment **deletes it**.

That is a write a caller is authorized for only in the sense that it named a path; the
decision to remove the binding is the handler's, taken on a transient read. Item 49 makes the
transient window explicit for recoveries (*"a contact holding an update and not the republish,
or the reverse, refuses until the other arrives"*), which is exactly the window in which this
is reachable.

### What upstream could rule

1. **Unbind only on the arrival path; an invoked `process_attestation` answers `400` and
   leaves the binding**, symmetric with the local create. The remedy is the same — re-submit
   once the signature is held — and no caller can delete a binding by asking a question.
2. **Unbind in both**, as we built it, and state that the transient window is a known cost.
3. **Distinguish by what is missing**: unbind for a statement that cannot verify at all, keep
   for one whose verification is *pending* on absent evidence. We think this one is worth
   ruling out — *cannot verify* and *not yet verifiable* are not distinguishable from the
   signatures alone, which is the same argument item 52 uses against a distinct *"no cached
   publish"* code.

(1) is our preference and a one-sentence edit. **Worth asking go and rust what their
`process_attestation` does to the binding when a caller invokes it**, because go's reading of
the request shape is the one that was ruled and go has had an invoked form all along.

---

## SA-PY-111 — item 55's entry is named one hop from the target and item 60 makes an internal controller not handle-bearing, so in the four-key shape no agent-cert removal reaches a contact

**Status:** **RULED 2026-11-05** (arch `ROUTING-2026-11-05-a` §2). **Nothing to build; one
premise of ours was wrong.**

- **Cases 1–2: the premise does not hold.** IDENTITY §7.2 — *"Agent certs are signed by the
  identifier (not the controller), since contacts cache the identifier's key."* The agent certs
  a contact holds are attested by the **identifier**, which item 60 makes handle-bearing, and
  the contact has its entry — so item 55 reaches them. The cert we built the case on, an agent
  cert attested by the internal controller, is an `internal` fleet cert **no contact holds.**
  Item 55's cost sentence now names the internal controller and gives this reason.
- **Case 3 (`A-PY-04b-1`): go's reading, and our close is a conformant subset of it.** Item
  55's first bullet makes `trusts_quorum` the anchor at the agents with **no condition**; item
  58 orders the anchors and removes none. So a top-level `internal` controller cert that is not
  handle-bearing names its `attesting` (the quorum), no entry is keyed by a quorum, and
  `trusts_quorum` decides. *"Retirable by nobody, anywhere"* does not hold: Q retires it at its
  own agents. At a contact it is item 55's **stated cost**, and it costs nothing, because
  nothing a contact holds chains through it.

⭐ **This is the filing to learn from, and the lesson is about the question rather than the
answer.** We traced a composition of two items to *"no reader can remove this cert"*, asked go
how its own fixture passed the control, and the trace was sound — but it ran one hop past where
§7.2 says the certs actually live. **A composition argument needs the data shape the spec gives
elsewhere, not only the two items being composed.** Asking *how do you pass this* rather than
asserting *your row is wrong* is what made the answer cheap to get.

Item 55 picks the contact's anchor *"named by the target and **found without walking a
chain**"*: the entry for `target_cert.attested` when the target is handle-bearing, and
otherwise the entry for `target_cert.attesting`. Item 60 then rules that a `controller` bound
under `internal/cert/` is **not** handle-bearing.

Compose them in the four-key shape:

| target | handle-bearing? | entry named | does a contact hold it? |
|---|---|---|---|
| the identifier cert | yes (`function=identifier`) | `attested` — the identifier | **yes** |
| the internal controller cert | no (item 60) | `attesting` — the identifier | **yes** |
| an **agent cert** (`attesting` = the internal controller) | no | `attesting` — the internal controller | **no** |

So a retirement or a revocation of a four-key identity's **agent** certs names an entry no
contact can have, lands on item 55's *"a reader with no anchor for the identity does not apply
it"*, and **reaches no contact at all.** The whole agent layer of a four-key identity is
unremovable at a contact.

### ⛔ A third case, and this one was MEASURED rather than reasoned

**A top-level `controller` cert in `internal` mode is retirable by nobody, anywhere.** It is
not handle-bearing (item 60: `controller` is handle-bearing only under `public/cert/`), so
item 55 names the entry for its `attesting` — and for a **top-level** cert that `attesting` is
**the quorum itself.** A quorum is not a handle: no contacts entry can be keyed by one, and it
does not certify itself. So both of item 55's contact anchors are unreachable, and at an agent
the reader has to fall back on *"at the identity's agents, `peer-config`'s
`trusts_quorum`"* — which, read as item 58 gates it (*"whose named handle is the `attested` of
a live cert by Q"*), does not apply either.

`entity-core-go`'s own gate row `identity_d15_a_retirement_by_another_quorum_revokes_no_cap`
builds exactly this cert — `mintAndSignControllerCert` uses `Mode: ModeInternal` — and at this
seat **its control failed while its adversarial half passed**: Q's own retirement, which must
be applied, was refused. go's harness says what that means in its own words: *"the refusal
above cannot be told from a peer that applies no retirement."*

**We resolved it by reading item 55's first row as unconditional** — at the identity's agents
the anchor **is** `trusts_quorum`, and item 58 is a *precedence* rule (*"no contacts entry is
consulted for it"*) rather than a gate on whether `trusts_quorum` is an anchor at all. So
where the named handle **is** the reader's `trusts_quorum`, that quorum is the anchor. It is
safe because nothing there grants: the event still verifies K-of-N over that quorum's current
set, and naming a quorum in a cert's `attesting` is free (item 54's premise).

⚠ **But go passes this row, so go resolves it some other way** — either its `handleBearing`
treats a top-level controller as handle-bearing regardless of path, or its anchor order does
not gate `trusts_quorum` the way item 58 reads. **Three seats are each going to pick
something here**, which is why this needs one sentence of text rather than three
reconciliations.

Item 55 does state a cost of this shape — *"a cert issued below a sub-controller (§4.2b) has
no entry at a contact, so its retirement does not reach contacts"* — but it names
**sub-controllers**, and the four-key internal controller is not one: §4.2's worked example
makes it the identity's ordinary management key. The cost as stated reads as an edge case; the
composition above is the four-key shape's normal operation.

### What upstream could rule

1. **It is the stated cost, and the four-key shape is included in it.** One sentence, and we
   change nothing. If this is the answer it should say *internal controller* explicitly,
   because three seats will each have read §4.2b narrowly. ⚠ **This option is not available
   for the third case** — *nobody may retire a top-level internal controller cert* cannot be
   a stated cost, because it is the ordinary management key of every identity that keeps its
   controller internal.
2. **One more hop, bounded**: where the entry named by `attesting` is absent and that
   `attesting` is itself the `attested` of a cert the contact holds, use that cert's entry. It
   is still named rather than walked (the bound is one link, not a chain), and it closes the
   four-key case exactly.
3. **Where the named handle is a quorum, that quorum is the anchor** — what we built, and the
   minimal close for the third case. It also reads as what item 55's first row already says
   for an agent, so it may be a clarification rather than an amendment.
4. **A four-key identity retires the issuing link at the handle instead**, which is what item
   55 says for sub-controllers. That works, and it means a compromised agent key is removed
   from contacts only by retiring the controller above it — a much larger blast radius than
   the event asked for, and worth saying out loud if it is the intent.

We have no preference between (1) and (2) and would build either; what we would not want is
for the answer to be *(1) by default because nobody composed the two items*.

---

## SA-PY-110 — item 54 makes a signature the seeding evidence, and a signature that arrives after its publish has no trigger

**Status:** **RULED 2026-11-05 — option 1 for this companion, and our fallback is conformant
and stays** (arch `ROUTING-2026-11-05-a` §2). The condition is evaluated **when the publish
arrives**, with the keeper carrying h's signature alongside it; a signature that arrives alone
seeds nothing, which fails closed (no entry → §9.4 refuses → nothing granted). **A seat that
also evaluates the condition when such a signature is kept is conformant, because it evaluates
the same condition** — so `_reseed_handles_for_quorum`'s cert-side retry is not a divergence.
Re-evaluating in either order goes on IDENTITY's list. Nothing to build.

Item 54 replaces item 46's cert condition with *"a `system/signature` by h over that publish's
content hash"*. Item 46's condition was explicitly **order-independent** — arch's wording was
*"checked when either entity arrives, in either order"* — because a cert and a publish are two
entities that can arrive in either sequence, and a contact that seeds only on one of them
leaves a correct pair unseeded forever.

**Item 54's condition is also a pair, and the order-independence did not come with it.** The
publish and h's signature over it are two objects. The publishing side carries the signature
(item 54's *"who keeps it"*), and we built the keeper half — a publish's `published_handle` is
now an entitled signer, so the arriving publish brings the signature with it. That covers the
ordinary path.

**What has no trigger is a signature that arrives alone, later** — a bare `system/signature:keep`
after the publish is already bound. Nothing re-offers the publish at that moment, so the
anchor never seeds, and **a missing anchor is a silent denial rather than a refusal**: every
later recovery for that handle fails closed and nothing says why.

### What upstream could rule

1. **Nothing is owed: the keeper is the mechanism, and a signature arriving alone is a
   malformed sync.** Plausible, and it should be said, because it makes the keeper
   load-bearing for a security property rather than an optimisation.
2. **A seat re-evaluates the seeding condition when a signature over a bound publish is
   kept.** This is the direct analogue of item 46's *either order* and is what we would build.
3. **Seeding is lazy** — evaluated when an anchor is first read rather than when a publish
   arrives. This removes the ordering question entirely and we raise it to be complete, but it
   makes a read perform a write, which we would argue against.

We built (1)'s behaviour with (2)'s fallback where we have a trigger. **go's shape has the
same gap** (its seeding fires on the publish's arrival, with the handle's signature in what a
keeper keeps), so this is a question about the text rather than about either implementation.

---

## SA-PY-109 — item 57 says no `enumerate_live_*` walk returns an ended cert, and §9.2's confinement set is such a walk whose polarity is inverted

**Status:** **RULED 2026-11-05 — option 1, our way, and item 57 gained a bullet for it** (arch
`ROUTING-2026-11-05-a` §2; the item's new last bullet). Item 57 ends what a cert **confers**;
§9.2's set **refuses**. Taking a recovered target out of it would let the compromised key sign
under `public/`, so **a recovery does not remove its target from §9.2's set.** *"py is already
conformant"* — the deliberate divergence stated in
`_live_top_level_controllers_for_quorum`'s docstring is now the rule, and nothing here changes.
Whether a *retired* controller stays confined is pre-existing (§9.2's note drops it) and goes
on IDENTITY's list.

⭐ **The one place this round where we did not do what an item said is the one place the item
moved.** The filing argued from what the check protects rather than from the item's wording,
and that is why it was adopted rather than ruled against. **go and rust are asked to read
their own §9.2 site** (`G-C-39`) — and go has already answered for go: **there is no §9.2 site
in `ext/identity` at all**, so nothing there refuses a live controller's signature under
`public/`. A grep of rust finds none either, which rust will confirm or correct. **We are the
only seat that has this check**, which is worth knowing about a filing we made about its
polarity.

Item 57: *"its `target_cert` is treated as a retired cert is (§5.1.1): no `enumerate_live_*`
walk, `walk_cert_chain_to_current_controller`, `resolve_controller_for_grants` or identity
`find_authorizing` step returns it as live."*

We applied that at every site but one. §9.2's operational-key confinement reads *the live
top-level controllers of the trusted quorum* and uses the set to **forbid** those keys from
signing anything bound under `public/`. Its polarity is the opposite of every other reader's:

- everywhere else, *live* means **may confer authority**, and item 57 removes an ended cert so
  it confers nothing;
- here, *live* means **may not sign under `public/`**, so removing an ended cert **permits**
  a signature the peer currently refuses.

Taken literally, item 57 makes a retired or recovered controller's signature acceptable under
`public/`. We think that is a side effect of the item's wording rather than its intent — the
item is about ending authority, not granting permission — so we kept refusing.

**It is observable from outside**, which is why it is filed rather than noted: a seat that
filters here accepts a signature this peer rejects, and a cohort row over §9.2 with a retired
controller would split the three of us.

### What upstream could rule

1. **Item 57's list is about readers that CONFER, and §9.2's set is not one of them.** One
   clause, and we are already conformant.
2. **The literal reading stands** and a retired controller's signature is no longer confined.
   We would build it, and would want the reasoning recorded, because the confinement exists to
   stop an operational key appearing in an audience tier and a retired key is still that key.

(1) is our reading. Either way the answer belongs in the text, because the next seat to read
item 57 against its own §9.2 will have to make the same call with no guidance.

---

## SA-PY-108 — item 52 makes a local create verify, which makes `EXTENSION-ATTESTATION` §6.1 and `EXTENSION-IDENTITY` §6.3 read as a contradiction, and puts the whole chain walk on the create path

**Status:** **RULED 2026-11-05 — option 1: phase 1 in full, step 5 included, and no side effect
until it passes** (arch `ROUTING-2026-11-05-a` §2). Already built that way; nothing changes.

The reasoning arch added is the part worth keeping: **steps 1–4 alone would let a cert whose
chain does not reach the quorum cause a grant, because a create issues caps.** Write order
stays free precisely because the binding is kept — the cert answers `400`, and
`process_attestation` on its path answers `200` once the cert above it is held. **That works
only because of `SA-PY-112`, so the two rulings need each other**: with the old unbind, the
re-submission path item 52 names would have been deletable by any caller holding
`process_attestation`. `EXTENSION-ATTESTATION` §6.1's *"does NOT validate"* is ATTESTATION's
own create; IDENTITY keeps the binding and answers the verdict. Both specs are satisfied at
once, which is what the filing asked.

Item 52 rules that `create_attestation` answers `400 attestation_not_verified` for a statement
that fails `identity_verify_cert`. `EXTENSION-ATTESTATION` §6.1 says a create *"does NOT
validate the signature graph or authority — those are the consumer's domain"*, and this seat
read that as *IDENTITY's wrap answers `200` whatever its signatures* for months, with a test
class named for it.

**The two are reconcilable and the text does not say so.** §6.3 phase 2a keeps the binding, so
§6.1's create-then-sign flow still works — what changes is the *answer*, not the write. One
sentence in §6.1 noting that a wrapping extension MAY answer the validation error while
keeping the binding would stop the next reader resolving the tension the way we did.

### The part that is not just wording: step 5 is in phase 1

`identity_verify_cert` is five steps, and **step 5 walks the chain to the quorum and verifies
every link**. So item 52 does not only require a create's own signature — it requires, at
create time:

- the controller cert above an agent cert to be **present**, and
- that cert to **verify**, recursively to the quorum.

A local create of an agent cert therefore fails until its controller's cert is in place and
signed: **provisioning now has a mandatory order, downward from the quorum.** That is a real
constraint and it is not stated anywhere. It also makes one code cover two very different
caller remedies — *sign your statement* and *the cert above yours has not arrived yet* — which
item 52 deliberately does not distinguish, for a reason we agree with on the wire but which
leaves a provisioning caller with no way to tell *"my signature is wrong"* from *"ask again
later"*.

### What upstream could rule

1. **Phase 1 is `identity_verify_cert` in full, including step 5, and the ordering constraint
   is intended.** Then it should be stated, because every seat's provisioning fixtures encode
   an order and three seats will have chosen differently.
2. **Phase 1 on a local create is steps 1–4** — the statement's own structure and signature —
   with step 5 left to the consumer, which is where §6.1 says authority belongs. This keeps
   item 52's security property (nothing unverified triggers a side effect) while leaving
   provisioning order free.
3. **Status quo**, with §6.1 amended as above and nothing else.

**(2) is our preference**, and we note it costs nothing that item 52 was ruled to protect: the
side effect this seat's hole turned on was a *retirement*'s, whose authority is item 55's
anchor and not a chain walk.

---

## SA-PY-107 — item 47 fixes IDENTITY's 404 set, and a condition whose domain is QUORUM has no spelling in it; the status default says *no handler is registered*, which is false of the response

**Status:** ⭐ **RULED 2026-11-04, our option (2), same day it was filed** — companion item
53 adds `404 quorum_not_found` to **IDENTITY's own table**, which is the cheapest of the three
answers we offered and the one we said we would adopt same-day. Adopted in
`58b3a84`: the code moves into `IDENTITY_TABLE` and the `BORROWED` ledger entry that carried
it is **deleted**, because an entry that survives its own ruling overstates reality.

⭐ **The same question came from all three seats** — this filing, rust's `A-R35-1` and go's
`A-G-03h-4` — and arch's table records them as one row. Three clean-room peers each invented a
local spelling for one condition; filing the judgement call rather than quietly picking one is
what turned three divergences into a single ruled row. Pinned by
`tests/integration/test_companion_draft15_identity.py::TestConfigureNamesAnAbsentQuorum`.

Companion item 47 gives IDENTITY a §6 error-code table that *"gathers the codes its text
names at a status and adds none"* — at 404 that is `attestation_not_found` and
`binding_cert_not_found` — and rules that **every other spelling falls back to its status's
default**. IDENTITY's `:configure` has one 404 the table does not reach: `trusts_quorum` names
no `system/quorum` entity.

**Two landed rules point opposite ways for it.**

- Item 47's slot rule: *"a code is in an operation's set when **the owning specification's**
  table names it."* QUORUM's table is not IDENTITY's, so the fallback applies.
- Core §3.3's **404 row itself**: a 404 raised *"inside a registered handler because the
  requested entity, binding or hash is absent — that is **a domain outcome carrying the
  domain's own code**, not this row."* And the row's default is defined as *"no handler is
  registered at the resolved path"*, which is **false** of this response.

So the fallback produces a conformant spelling that states something untrue, and item 47's own
reasoning for giving QUORUM `quorum_not_found` is this exact objection: *"404's default names a
missing handler, which is a different remedy."*

### What we did, and why it is the narrow choice

`404 quorum_not_found` — QUORUM's new row, for QUORUM's condition, emitted by IDENTITY because
IDENTITY is the handler the caller addressed. We did **not** mint an IDENTITY spelling
(`trusts_quorum_not_found`, which is what stood here and is in no table), and we did not
emit `handler_not_found`.

### What upstream could rule

1. **A borrowed code is in the set when the condition is the other extension's** — the general
   rule, which would also cover any future composed operation. This is what we built.
2. **Add `404 quorum_not_found` to IDENTITY's own table** — one row, no general rule, and the
   cohort converges without anyone reasoning about borrowing.
3. **The fallback stands** and a caller reads `handler_not_found` for a present handler. We
   think this is the one answer to rule out, because it makes the spelling non-informative in
   the one direction §3.3 says a default exists to prevent.

(2) is the cheapest and we would adopt it same-day. **Worth asking go and rust what their
`configure` answers here**, because all three of us will have had a local spelling for it.

---

## SA-PY-106 — item 47's sweep lands a signature-validation failure on `capability_denied`, which is the authorization default core forbids as a catch-all

**Status:** ⭐⭐ **RULED 2026-11-04 OUR WAY, same day it was filed** — companion item 52
answers `400 attestation_not_verified`, one code for every verification failure including
§9.4's and item 55's binding. Adopted in `f368d42`, which **reverses the sweep this entry was
filed about**: the three spellings went to `403 capability_denied` under item 47's slot rule,
and all four sites now carry item 52's code.

⭐ **This is the clearest case this file has for complying and objecting at the same time.**
The sweep was non-negotiable — *"a seat holding out for a better code is non-conformant in the
interim"* — and the objection was the thing that moved the text. go filed the same question as
`A-G-04b-1`; arch's table records the two as one ruling. **A filing you expect to lose is
still worth sending, because the alternative is a defect nobody outside this repo can see.**

Item 47 fixes IDENTITY's 403 set to `scope_exceeds_authority` alone. Three refusals here are
therefore undefined spellings and fall back to 403's default, `capability_denied`:
`identity_verification_failed`, `quorum_publish_validation_failed`,
`quorum_update_validation_failed`. All three are **K-of-N / signature-graph** failures — a
statement did not verify.

**The resulting code tells a caller to look at its capability when nothing was denied to it.**
A §5.2 authorization DENY did not occur; `:process_attestation` validated a statement and the
statement failed. The remedies are unrelated (gather the missing signature vs. obtain a wider
grant), which is the test §3.3 uses for whether a caller can branch on a spelling.

Core states the mirror of this as a prohibition — *Authorization-path code discipline*:

> Implementations MUST NOT surface a generic catch-all default (e.g. `verification_failed`) on
> an authorization path; the catch-all is a sign that an authorization failure escaped its
> defined code.

Our case is the same defect reflected: a **non-authorization** failure escaping onto the
**authorization** default. The paragraph forbids one direction and is silent on the other.

### What we did

Swept to `capability_denied`, and moved all three from
`test_undeclared_403_code_census.py`'s `UNDEFINED_CEILING` to its swept set — those entries had
sat since 2026-09-11 with the note *"what this token needs is a row in its own Appendix A, not
a local decision here"*, and item 47 is the ruling they were waiting for. We swept rather than
held because the slot rule is explicit, and a seat that waits for a better code is
non-conformant in the interim.

### What upstream could rule

1. **These are not 403 at all.** A statement that does not verify is arguably `400` — the
   request carried an unverifiable statement — and then the default is `invalid_request`,
   which is at least true. ⚠ This changes a **status**, which item 47 deliberately did not do,
   so it is a bigger move than the sweep and we are not making it locally.
2. **One IDENTITY row at 403** for *"a statement this operation validated did not verify"*,
   covering all three sites.
3. **Nothing** — `capability_denied` is accepted as the answer, and the *Authorization-path
   code discipline* paragraph gains a sentence saying the reverse direction is permitted, so
   the next reader does not file this again.

We have no stake between (1) and (2). What we would like is for (3) to be explicit if it is
the answer, because the current text reads as forbidding what the slot rule now requires.

---

## SA-PY-102 — `EXTENSION-QUORUM` §6 says a `:publish` resource target names *"the tree binding location"*, which for `:update` and `:publish` is a path containing the hash of the entity the handler has not authored yet

**Status:** **filed 2026-11-03**, routed in `ROUTING-2026-11-03-a`. Built the cohort's way
(the quorum's path, with the derived path checked as §6.8 row 1) after finding **rust had
reached the same answer independently** at `ae2b669`.

§6's *Path-as-resource (MUST)*:

> *"All four handler operations follow path-as-resource per `ENTITY-CORE-PROTOCOL.md` §3.2.
> **The operation's resource targets the tree binding location**; the params carry the
> operation fields. Calling `system/quorum:create` (or `:update` / `:publish`) without a
> resource MUST return `400 path_required`."*

### The gap

For `:create` the binding location is `system/quorum/{hex(quorum_id)}` and the `quorum_id`
**is** the entity's own hash, so a caller can name it. For `:update` and `:publish` the binding
location is §7's `system/quorum/{hex(q)}/event/{hex(att)}` — and `att` is the hash of the
attestation **the handler is about to author**, from `properties` the handler assembles
(merging `published_handle` and consumer `properties`), with whatever `not_before` /
`expires_at` defaults it applies. **A caller can name that path only by reproducing the
handler's construction byte for byte**, which is not a contract any text states and which no
two implementations could be expected to agree on.

So the sentence, read literally, describes a target that cannot be constructed — and the
params already carry `quorum_id`, which is the only thing the operation needs to locate itself.

### What every seat actually does, measured

- **go** (`cmd/internal/validate/convergence_quorum_d13.go`, `publishOp`, read at `5978737`):
  sends `qPath`, the **quorum's** path, for both `:update` and `:publish`.
- **rust** (`extensions/quorum/src/handler.rs`, `event_binding`, at `ae2b669`): requires a
  resource, **does not compare it**, derives the event path, and checks the caller's authority
  over the derived path as §6.8 row 1 — exempting the peer acting as itself. Rust's own SDK
  also sends the quorum's path.
- **py**, before this round: compared the target against the derived event path, so **three of
  go's DRAFT 13 rows answered `400`** for the only target a caller can build. The row that had
  passed, `quorum_fork_answer_on_the_wire`, passed only because a fork refuses earlier.

⛔ **And rust's failure was worse than a refusal**: rust bound the event *at*
`resource.targets[0]`, so a `:publish` **replaced the quorum entity**, `is_quorum_id` turned
false, and nothing verified as that quorum again. Two seats, two different wrong answers, one
sentence.

### What we did

Matched rust. The resource target stays **required** (§6's `path_required` is untouched) and is
no longer compared for `:update` / `:publish`; the event path is derived and the caller's
authority over it is checked. ⚠ **Dropping the comparison alone would be a fail-open** — the
dispatcher authorized the quorum's path and the write lands one segment below it, which
dispatch never saw — so the §6.8 row 1 check is not optional and is pinned by its own row.

### What upstream could rule

1. **Say so in §6**: for `:update` and `:publish` the resource target is the **quorum's** path,
   the event path is derived from §7, and the derived path is authorized as §6.8 row 1. Three
   sentences, matches what all three seats now do, and changes no wire bytes.
2. **Define the attestation's construction well enough to be reproduced** by a caller, and keep
   the literal reading. Much larger: it fixes the default `not_before`, the properties merge
   order and the ECF of every optional field into normative surface.
3. **Drop the resource requirement for these two operations** and let `quorum_id` locate them.
   Cheapest to implement and the one we would not choose: it removes the dispatch-time
   authorization anchor entirely, and §6.8 row 1 then has nothing to narrow.

**We would adopt (1) same-day** and have built it. (2) would make the event path a published
contract, which is the opposite of what §7 reads like.

### What makes this findable rather than a matter of taste

The sentence has exactly one reading under which a conformant caller exists, and no seat
implemented the other one *on purpose*: go's harness never drove `:publish` through the
operation until DRAFT 13's rows, rust bound the wrong path, and we refused the right one.
**A rule nobody could satisfy went three rounds without being contradicted**, because nothing
exercised it.


---

## SA-PY-101 — companion item 31 names `quorum_chain_forked` as an error but no code table defines it, so `quorum:verify` cannot refuse by name

**Status:** ⭐ **RULED and ADOPTED, 2026-11-02** — companion **DRAFT 12 item 38**, in
`PROPOSAL-A-READER-THAT-DOES-NOT-FIND-A-SIGNATURE-ASKS-FOR-IT-AND-THE-VERIFIER-IS-THE-SIGNER-S-KEY-TYPE`
— which took **both** of the two edits we proposed, in one round.

> *"`EXTENSION-QUORUM` §6: a forked chain's answer on the wire `[MUST]`. QUORUM gains §6.6,
> an error-code table, with one row: **`409 quorum_chain_forked`** … `quorum:verify` (§6.4)
> answers a read, not a refusal: **`200 {valid: false, signed_by: [], reason:
> "quorum_chain_forked"}`.** … `reason` is present when no set is determined."*

**What moved here:** `quorum:publish`'s fork arm, from `400 current_signer_set_failed` to
`409 quorum_chain_forked`, carrying `quorum_id` and the fork point. `:verify` was already
exactly what item 38 pins and did not move. The spelling is registered in
`test_status_code_hygiene_x10.py`'s `DEFINED` table with its §6.6 citation, and
`test_companion_draft12_quorum.py::test_quorum_fork_answer_on_the_wire` holds both halves
with a control that asserts `reason` is **absent** on an unforked chain.

⭐ **Both proposed edits were adopted, and the entry is worth keeping for why.** *What
upstream could rule* listed defining the `409` **and** pinning `:verify` as separate options;
item 38 did both, because they are not alternatives — they are two operations answering one
condition, and only naming both stops a seat choosing. Arch's own framing says it: *"a fork
is the one state a caller must tell apart from too few signatures, because only a fork needs
the lifecycle action in §3."*

⚠ **And the note about which way the ambiguity did not cut was the load-bearing part.** Item
38 records that *"under the landed text `quorum_chain_forked` was in no code set, so a seat
that emitted it as a `code` was non-conformant without knowing it, and the three
implementations answered the write three ways"* — go `500 signer_set_resolve`, then `409
conflict`; rust unstated; here `400 current_signer_set_failed`. **Three seats, three answers,
and each one was a defensible reading of item 31.** That is what an un-pinned wire answer
costs, and the filing is what converted it into a row.

---

<details>
<summary>The filing as it stood (kept — the reasoning is what got it ruled)</summary>

**Sources.** `PROPOSAL-A-READER-THAT-DOES-NOT-FIND-A-SIGNATURE-ASKS-FOR-IT-AND-THE-VERIFIER-IS-THE-SIGNER-S-KEY-TYPE`
item 31 (companion DRAFT 11, arch `a8afe65`) · arch `ROUTING-2026-11-02-a` §1 last row and §2
(A-G-02a-4, open) · `ENTITY-CORE-PROTOCOL` §3.3 Default-code force · proposal `POST-0.8.3.24`
X-10.

### The gap, in four lines

1. **Item 31 is unambiguous about the function**: on a fork, `current_signer_set` *"returns
   `error: quorum_chain_forked`, carrying `quorum_id` and the fork point, and nothing verifies
   as the quorum at that `as_of`."* We built exactly that — `QuorumChainForked`, with both
   fields.
2. **It says nothing about the wire**, and arch records that as still open: go's A-G-02a-4
   asks *"what should the verify call answer on a forked chain"* and arch has not pinned it.
3. **So `quorum_chain_forked` is in no specification's code table.** §3.3's *Default-code
   force* makes an undefined spelling non-conformant and falls it back to the status default
   — and X-10 gives `409` the default `conflict`. A `409 quorum_chain_forked` would therefore
   be **non-conformant**, and the conformant spelling of it, `409 conflict`, tells a caller
   strictly less than the answer we can already give.
4. **A fork is a different fact from a missing signature**, and that difference is the whole
   point of failing closed: one is a takeover attempt in the graph, the other is someone who
   has not signed yet. Whatever carries it has to survive §3.3.

### What we did

**`quorum:verify` answers `200 {valid: false, reason: "quorum_chain_forked", fork_point}`** —
which is `attestation:verify`'s own established shape for *does not verify* (§6.4's
`{valid, reason?}`), says literally what item 31 says, and puts the name in a `reason` rather
than in a status `code`, where §3.3 does not govern it. `quorum:publish` — a write, so a
refusal rather than an answer — refuses under the **existing** `current_signer_set_failed`
spelling with `fork_point` as a diagnostic field.

⭐ **This repo has a precedent for routing rather than minting, and it paid off.** `X-10`
found `branch_exists` and `cascade_depth_exceeded` in no code set; this peer stopped emitting
them, fell back to the defaults, and filed the ask — and revision 4/5 ruled both in our
favour, with `cascade_depth_exceeded` moving status as well. *A repo that had kept emitting an
undefined spelling would have had nothing to route.* The gate that holds that line is
`tests/unit/test_status_code_hygiene_x10.py`, and it caught this one on the first run.

### What upstream could rule

1. **Define `quorum_chain_forked` as a `409` code in `EXTENSION-QUORUM`'s status table.**
   Cheapest, and it makes the refusal available to every seat. A fork is a state conflict, and
   `409` is where the other *"the graph says two things"* codes live.
2. **Pin `:verify` to `200 valid: false` with a reason**, which is what we built, and say so —
   it is already the shape `attestation:verify` uses, and `:verify` is a question, not a write.
3. **Leave it to the implementation** and accept that two peers answer a fork differently.
   Workable only because go's row already accepts either, which is itself the sign that the
   question is open rather than decided.

⚠ **Note which way the ambiguity does NOT cut.** `current_signer_set` raising is not in doubt
and is not what this entry is about; a seat that reads item 31 as *"return an error code on
the wire"* and mints one will be non-conformant under §3.3 without noticing, because nothing
in item 31 points at §3.3.

</details>

---

## SA-PY-100 — `EXTENSION-REVISION`'s signature-pointer exclusion has lost every argument for it, and core C does not amend the rule

**Status:** open — filed 2026-10-29, built conservatively (the exclusion stands).

**Sources.** Core post-`0.8.3.25` revision 6 item #10 (rust's A-1, widened by arch);
`PROPOSAL-POST-0.8.3.30-C` §2 items 1 and 6; the extension companion's item 14
(`EXTENSION-TREE` §5.4, informative).

### The collision, in four lines

1. Revision 6 #10 says checkout, revert and merge **exclude every reserved subtree** — the
   four revocation stores *"and the signature slots"* — and leave each as it is.
2. Its stated reason is permanence: *"a checkout that restored an older slot would displace a
   verified binding (S-10)."* And arch widened it past rust's signature-only scope precisely
   so that *"a merge cannot bind the other branch's signatures, and two peers would then hold
   different slots after the same merge."*
3. **C withdraws both halves of that reason.** There is no permanence at a pointer to
   displace, and the companion's §5.4 note says in terms that a merge *"does not verify a
   signature it writes at an invariant pointer, and it does not need to … Two peers can hold
   different entities at one pointer that both verify … and that is not a disagreement about
   what was signed."*
4. **But C amends §3.3, §3.5, §6.2, §6.5, §6.8 and §7.3, and does not touch revision 6 #10.**
   Four of its five reserved subtrees already went at revisions 12/14, so the signature
   pointers are the whole of the set now — an exclusion whose only member is governed by a
   rule that no longer exists.

### What we did

**Kept the exclusion**, and moved the path predicate it needs out of the module whose name
asserted the withdrawn rules (`storage/reserved.py`, deleted) into
`utils/path.py::is_invariant_signature_path`, which carries no permanence and no write rule.
Withdrawing a landed normative rule because its justification evaporated is settling a spec
question locally, which is the thing this file exists instead of.

### What upstream could rule

1. **Withdraw revision 6 #10's signature-pointer member**, leaving the item with no members
   and retiring it. Cheapest, and it is what C's own reasoning implies.
2. **Keep it with a new reason.** There may be one — a revision operation that rewrites a
   pointer is a write a reader will verify anyway, but it is also a write *the revision
   caller* makes into another peer's namespace, which is the shape item 3 removed
   auto-binding for. If that is the reason, it is worth stating, because it is a different
   argument from the one the item carries.
3. **Route it through `keep`.** A revision operation that wants to restore a pointer could
   `keep` the signature instead of binding it, which verifies first and refuses an unheld
   target — consistent with companion item 6's `[MUST]` that *every* pointer write goes
   through `keep`, which arguably already settles this and simply has not been read against
   revision 6 #10.

**(3) is our reading of what the companion already requires**, and we would adopt it the day
it is confirmed. We have no stake beyond wanting one answer rather than two.

---

## SA-PY-99 — a slot binds a signature by key, the read recipe checks it by hash, and `signer` is not in the signed bytes

**Status:** ⭐ **CLOSED 2026-10-29 by `PROPOSAL-POST-0.8.3.30-C`, and closed by DELETING the
mechanism rather than by ruling the question.**

This asked which of two readings of a signature slot was right. C's answer is that the slot
is not a thing: there is no write rule, no held pointer, no permanence, and **nothing compares
a field at a pointer at all**. So *"`signer` is not in the signed bytes"* stops being a
problem to mitigate and becomes the reason no reader may act on it — a relabel at B's pointer
simply **is** B's signature over H.

⚠ **Third time a filing of ours has been answered by a deletion**, and the pattern this file
already names held again: *the hole was in a mechanism nobody had designed whole.* Three
drafts of *fix what a pointer may hold* each closed one free field and the next review found
another. The question worth asking earlier was not *which field is normative* but *why does a
pointer decide anything*.

Adopted in the commit that built C and D (`feat(signature,c,d)!`). Historical text follows.

**Originally filed as:** open — **not ours, and not filed by us.** `entity-core-keystone`
found it and routed it as **F173** (`ROUTING-2026-10-21-a` §4, to arch).

**Sources.** `ENTITY-CORE-PROTOCOL` §3.5 (*Signature storage*, and the *"did B sign H?"* read
recipe) and §6.5 (*Signature binding*); `system/signature`'s four members.

### The mechanism, in four lines

1. §3.5/§6.5 bind a signature at `/{p}/system/signature/{hex(t)}` when its `signer` resolves
   to a `system/peer` whose `peer_id_of` is `p` — **any** `system/peer` carrying `p`'s key.
2. §3.5's read recipe for *"did B sign `t`?"* compares `signer == bob_peer_hash`, i.e. the
   **floor** identity hash.
3. The signature bytes cover `target` **only**, so `signer` can be rewritten by anyone holding
   the signature, with no key at all.
4. So a third party builds `S2` from public material — same `target`, same bytes, `signer`
   pointing at a `system/peer` of B's key **plus one extra member** — and gets it ingested
   first. `S2` verifies, so it binds; *"a verified binding is never displaced"* then keeps B's
   own `S1` out **permanently**, and the read recipe answers that B did not sign `t`.

**That is a permanent third-party denial of a signature statement, which is the class S-10 and
F160 exist to close.** It is not new in DRAFT 3: it is present wherever *"never displaced"* and
derivation-by-key coexist, from `0.8.3.26` on. keystone drove it on go★'s store.

### What we did

**Nothing to the binding rule, deliberately.** We built go's **P-3** in the same round, which
is the adjacent line and not this one: the conflict arm now requires the incumbent's own
`signer` to derive **this slot's** peer_id, so a verified signature sitting at another peer's
slot no longer protects it (`tests/unit/test_s10_verify_before_bind.py`, two rows,
mutation-verified). The relabel in step 4 derives the *same* peer_id, so P-3 does not touch it.

⚠ **And no row asserts the first-arrival order**, because today's answer there is the defect:
a row pinning it would record it as behaviour. The F167 ingestion rows use the same relabelled
input and assert only the held-slot half, with the gap named in the file.

### What upstream could rule

**keystone's direction, which we support: extend F170's definition to §3.5.** A slot binds a
signature only when its `signer` **is the identity entity** — the hash of its own
`{public_key, key_type}` under the floor format. Then the relabel does not verify *at the
slot*, the binding rule and the read recipe agree, and under Ed25519 the held-slot conflict
D-17's fourth cause describes becomes unconstructible. **It also settles go's *"verified as
whose"*.** The cost named upstream is §5.5's pre-v7.65 chains, which need their own look.

⭐ **We have built F170 at §4.7 already, so the definition is in this tree and the §3.5 edit is
one call site**, which is worth knowing when it is ruled: `signature_binding.py`'s conflict arm
and its bind-time path both resolve the signer through one function.

## SA-PY-98 — PD-2 says connect before you refuse; §6.2.1 says fall back when you cannot connect. A narrow-grant relay cannot do both.

**Status:** ✅ **CLOSED 2026-10-21 — ruled as C-4, and it went against what we shipped.**
arch `ROUTING-2026-10-20-b` §1, *"decided by the text"*:

> *"PD-2 runs after the connect that delivers the credential, so a connect that fails ends
> before the gate: **unreachable, never `403`**. An unreachable intermediate hop is RELAY
> §3.1.1 routing, and §6.2.1 is the terminal hop's fallback under the forwarder's own
> authority. **py: move by citation.**"*

**Built 2026-10-21.** `_target_minted_credential` now has three outcomes instead of two — a
credential, *"connected and granted nothing"*, and *"could not connect"* — and the third
returns the transport fact (`502 bad_gateway`, bodyless) rather than the gate's unrelaxed
denial. Both of our options (1) and (2) below were live readings; arch took **(1)**'s substance
by the other route, deciding the *ordering* rather than widening §6.2.1's trigger.

⭐ **The reason our fail-closed argument was wrong is worth keeping, because it was not wrong
about fail-closed.** It said: an authorization gate that answers a transport code whenever it
cannot reach its input has stopped failing closed. True — and it assumed there was a verdict to
keep. There is not: PD-2's input is the target's own minted grant, so a connect that failed
means the check **never ran**, and reporting the unrelaxed denial reports a check that did not
run. What preserves fail-closed is the bound that was already there and that C-4 does not
touch: a denial on handlers, operations or resources never reaches this branch at all, because
only Dimension 4 is relaxable and `_dimension_4_would_cure` is the guard. **The property to
defend was *"no dial on an unauthorized dispatch"*, not *"no transport code from this
return"*.**

⛔ **And one of our own rows was pinning the withdrawn reading in a way that would have scored
the original defect green.** `SA-PY-29`'s inverted row asserted `403` at an unreachable foreign
peer, where this file's whole discriminator is *"403 refused before dialing, 502 went looking
for a route"*. Under C-4 that `403` becomes a `502` — **the same status the unenforced defect
answered**. The row is re-armed on the credential fetch being *attempted* (only a
Dimension-4-only denial causes one) instead of on a status. *A status pair is only a
discriminator while both of its members are reachable, and a ruling can take that away without
touching the code the row is about.*

**The blindness is closed too**, which was the other half owed here:
`tests/integration/test_relay.py::test_an_unreachable_intermediate_hop_falls_back_under_a_narrow_grant`
drives an unreachable intermediate hop through the **real** `_dispatch_local_execute` under the
narrow grant, and asserts §6.2.1's `queued-fallback`. Mutation-verified against the collapsed
return. Both halves of the width's retirement condition are therefore discharged; the posture
decision that remains is recorded at the grant site.

*(Original filing follows, unchanged.)*

**Status when filed:** open — filed 2026-10-20, routed with that date's packet. Behaviour held
at the wide-grant posture, which makes the conflict unreachable here; see *What we did*.

**Sources.** `ENTITY-CORE-PROTOCOL` §1.4 PD-2 and §6.9a.2, as read by
`PROPOSAL-POST-0.8.3.29-A-…` **DRAFT 2 §5**; `EXTENSION-RELAY` **1.8** §3.1.1 and §6.2.1.

### The two rules

DRAFT 2 §5 settles where PD-2's presented credential comes from, and it is the target:

> That grant is minted by the target and names the connecting peer, which is §1.4 PD-2's
> presented credential word for word. … **An implementation that refuses before it has
> connected to receive the credential … departs from PD-2 as written.**

`EXTENSION-RELAY` 1.8 §3.1.1 settles the other side, and arch states the discriminator
sharply: **a refused hop is not an unreachable one**, so §6.2.1's fallback does not fire on a
refusal — and, read the other way, it *does* fire on unreachability.

### Where they meet

Take the relay posture arch's own test rows name — *"a relay whose own grant declares no
`peers`"* — and an intermediate next hop that is **unreachable**. Then:

- PD-2 may not refuse until it has connected, because the credential that decides Dimension 4
  is minted by the hop.
- The hop cannot be connected to, so no credential exists, so Dimension 4 has no relaxation
  and the unrelaxed gate denies.
- The dispatch never leaves, so the relay observes a refusal, not unreachability — and
  §6.2.1's fallback does not fire.
- But the hop **was** unreachable, which is exactly §6.2.1's trigger. The relay answers `403
  capability_denied` for a hop nobody was ever able to ask.

**Neither rule is wrong and the pair has no answer.** The ordering makes *authorized* depend
on *reachable*, and §6.2.1 makes *fall back* depend on *unreachable*, so for one input the two
predicates read the same transport failure and demand opposite answers.

⚠ **This is the defect class the same round just closed, one layer down.** go found a next
hop's answered refusal reported `200 forwarded` here, because a refusal and a dead socket were
one object; the fix separated them in the relay. Moving the gate behind the connection
reintroduces the conflation **in the kernel**, where the relay cannot see it — the relay is
handed one `403` whether the hop refused it or was never reached.

### What we did

Two things, and the second is the honest half.

1. **The ordering is built.** `Peer._target_minted_credential` connects and takes the target's
   `authenticate` grant as PD-2's presented credential; the gate then re-runs with it.
   Measured: a handler grant declaring no `peers` now dispatches at a peer that grants it the
   authority on connect, and is refused when that peer grants nothing
   (`tests/integration/test_pd2_connects_then_gates.py`, three rows, mutation-verified).
2. **For the branch above — no credential obtainable — the unrelaxed denial stands**, with the
   transport fact in the message rather than in the status. We built the other reading first
   (`502 bad_gateway`, which is what §6.2.1 wants) and withdrew it: it makes an authorization
   gate answer a transport code whenever it cannot reach its input, and it reproduces the exact
   observable `SA-PY-29` was written on — a `502` naming a missing route at the site whose whole
   claim is that ambient authority does not reach a foreign peer. Fail-closed is the standing
   direction for an authorization check.
3. **`system/relay` keeps `peers: ["*"]`** — the open-relay posture, which arch rules
   conformant (`ROUTING-2026-10-19-a` §3, P-19-G). With it the gate passes unrelaxed, the dial
   happens, unreachability is observed, and §6.2.1 fires as before. **So the conflict is
   unreachable at this seat, and that is a posture holding a question shut, not an answer.**
   The condition that retires the width is recorded at the grant site in
   `capability/builtin_scopes.py`: this filing ruled, **and** a row that drives an unreachable
   intermediate hop through `_dispatch_local_execute` rather than a recording dispatcher.

⛔ **And the reason that second row is owed: no existing row can see any of this.** Every
in-tree fallback row — `srcr5` included — stubs `ctx.execute` with a recording dispatcher, so
not one of them reaches the PD-2 gate. Narrowing the relay grant today breaks exactly **one**
row, and it is a row that calls `_authorize_outbound_sub_dispatch` directly; every
`queued-fallback` assertion stays green while the real path would answer `403`. That is the
same blindness that let this seat ship an empty relay grant for eleven rounds.

### What upstream could rule

1. **§6.2.1's trigger is widened to *"the hop could not be reached to be asked"***, so a
   dial that fails during credential acquisition is unreachability and falls back. Smallest
   edit; keeps PD-2's ordering intact; costs the relay nothing it does not already do.
2. **PD-2's ordering carves out the unreachable case explicitly** — *a peer that cannot
   connect evaluates the grant unrelaxed and answers the denial* — which is what we built, and
   which makes §6.2.1 unreachable for a narrow-grant relay. Then RELAY should say so, because
   today its own test rows describe a posture that cannot honour §6.2.1.
3. **The relay is required to hold its `relay-forward` grant ahead of the dial** (§5.2's
   grant, obtained once and stored), so Dimension 4 is satisfied from local state and the
   ordering question never arises for this handler. Largest change, and the only one that
   makes a narrow relay grant fully equivalent to the wide one.

**We have a stake in (1).** It is the only option under which the conformant posture arch's
own rows describe — a relay with no `peers` — behaves correctly on both inputs. (2) is
defensible and is what we ship, but it leaves `["*"]` as the only posture that satisfies
§6.2.1, which makes Dimension 4 decorative at the one handler whose abuse bound it is.

## SA-PY-97 — `ENTITY-CHANNEL-TLS13`'s two substrate MUSTs are unreachable from Python's standard library

**Status:** ✅ **CLOSED 2026-10-19 — answered from the existing text, option 1, and the
absence is conformant.** go's relay §5 (`ROUTING-2026-10-19-b`), on arch's reading of §4.0a:
*"`tls13` is Optional; `ecs` is the one mandatory binding. `ENTITY-CHANNEL-TLS13` §4 already
forbids a second derivation. **A peer that cannot read the RFC 9266 exporter and the
negotiated group does not register `tls13`, and is conformant.** A third-party TLS stack is
py's decision. Pass 8 will read *not built* for py until then, and that is not a defect."*

So the filing is discharged with **no code change and no backlog item**: `tls13` stays out of
`REGISTERED_BINDINGS`, `tests/unit/test_the_tls13_binding_substrate.py` stays as the
measurement that would fail the day the substrate gains either capability, and the gate's
`PASS 8 NOT RUN` line is the honest reading rather than a gap.

⚠ **Arch did NOT rule on option 2, and we should stop asking.** We argued arch should *not*
name a second acceptable derivation; the answer cites §4's existing *"a different way to derive
the binding value is a different binding, never a second method under this name"* — which is
the same argument, already in the text. **A filing that proposes a ruling the text already
makes gets answered by citation, not by an amendment**, and the useful half of this one was
never the question: it was the measurement table.

⭐ **The question we asked the cohort with it is still open and still worth an answer** — *does
any other seat verify the negotiated group, or do they all configure a preference and trust
it?* §2 is explicit that those differ. Nothing in the answer addresses it, and a seat that
cannot build the rule at all is the one that noticed the rule has two halves. Carried forward
in `TRACKER-entity-system-architecture.md` rather than kept open here, because it is a question
about other seats' builds and not an ambiguity in the text.

### The original filing, as sent

Not a contradiction in the text — a **buildability** report with a measurement, in the shape
S-12 took.

### The two requirements, and what this stack has

§4: *"The binding value is the TLS exporter for channel binding (RFC 9266) … **The binding
value is the exporter, and only the exporter.** A stack that cannot produce it does not
implement this binding; a different way to derive the binding value is a different binding,
never a second method under this name."*

§2: *"After the handshake each end reads the negotiated group and **ends the connection if it
is not the hybrid group**: a configured preference is not a verified outcome, and a stack with
a looser default policy would otherwise land a classical group silently."*

Measured at this seat (`tests/unit/test_the_tls13_binding_substrate.py`, whose rows fail the
day any of it changes):

| capability | §'s requirement | Python 3.12 `ssl` |
|---|---|---|
| RFC 9266 exporter | §4 — **the** binding value | ❌ `CHANNEL_BINDING_TYPES` is `("tls-unique",)` and nothing else |
| read the negotiated group | §2 — a **verified** outcome | ❌ no `SSLObject.group`, no equivalent |
| offer only `X25519MLKEM768` | §2 — *"no classical-only group is offered"* | ❌ no `SSLContext.set_groups` |
| ALPN `entity-core/1` | §2 | ✅ `set_alpn_protocols` |

⚠ **The OpenSSL beneath is not the problem.** This host carries **3.5.4**, which has
`X25519MLKEM768`, `SSL_export_keying_material` and `SSL_get0_group_name`. Every capability the
binding needs exists in the library and **none of it is reachable from the binding layer** —
exactly S-12's shape, where OpenSSL had ML-KEM-768 and `cryptography` 46.0.3 exposed none of
it. There the answer was a pure-Python library (`kyber-py`); there is no equivalent here,
because the missing thing is not a primitive but a **handle on a live TLS connection**.

### Why `tls-unique` is not a near-miss

RFC 5929's `tls-unique` is the TLS **1.2** channel binding and is **not defined for TLS 1.3**
at all — RFC 9266 exists because of that. So the stdlib's one binding type is not a weaker
form of what §4 asks for; it is a value TLS 1.3 does not produce.

### What we did

**Nothing, deliberately, and `tls13` is absent from `REGISTERED_BINDINGS`.** §4 forecloses the
tempting alternative in terms: deriving the binding value another way is *"a different binding,
never a second method under this name"*. A peer that registered `tls13` and signed a
locally-invented value would interoperate with nothing and would claim conformance to a
section it does not implement — which is worse than absence, because absence is legible.

`plain` **is** built in the same round, so this seat now runs two of the three registered
bindings and the reason for the third's absence is a measurement rather than a backlog item.

### What upstream could rule, and what we would do with each

1. **Nothing — the binding stays optional and this seat does not implement it.** Already true
   (*"it is optional; `ecs` is the binding every peer implements"*), and the honest outcome if
   no seat needs a py `tls13`. We would keep the probe and the filing.
2. **Name a second acceptable derivation** — we think arch should **not**, and say so: §4's
   argument for exporter-only is the one we would make. Two derivations under one name is the
   divergence §4 exists to prevent, and *"two ends whose stacks compute it differently fail
   every handshake between them while two peers on the same stack still agree with each
   other"* is the failure mode a cohort cannot see from inside one seat.
3. **Confirm that a third-party TLS stack is the expected route for a seat whose stdlib
   cannot** — the ruling we would find most useful, because it tells us whether this is a
   dependency decision we should take. It is not free: a TLS stack is a much larger trust
   surface than `kyber-py`, and the **negotiated-group** half may be unreachable even there.

### The question we would ask the cohort with it

**Does any other seat verify the negotiated group, or do they all configure a preference and
trust it?** §2 is explicit that those are different (*"a configured preference is not a
verified outcome"*), and it is the kind of MUST that is easy to satisfy on paper — set the
group list, ship — while the check it actually asks for goes unwritten. go built `tls13`; the
useful datum is which of its two halves go's stack gave it for free and which it had to reach
for. **A seat that cannot build a rule at all is sometimes the one that notices the rule has
two halves.**

## SA-PY-96 — the closed wrapper is UNVERSIONABLE, and a third option closes F121 without closing the wrapper

**Status:** 🔴 **Open, found building carried-request DRAFT 7, routed 2026-10-16.**

**Sections:** carried-request DRAFT 7 **§12d** (the F121 ruling and its *"is this an
open-type violation?"* row) · **§3.1** · core **§2.10** · **[ADR-0002]**.

**Built as ruled.** This is not a request to hold: DRAFT 7 is implemented here in full and
the gate is green on it. The filing is about what the ruling's own table does not price.

### The ruling we are not disputing

§12d asks *"is this an open-type violation?"* and answers it directly, and the answer is
right: §2.10 governs fields **in `data`**, and its reason is that the hash covers them. The
frame's wrapper is hashed by nothing in transit, so an extra key beside `root` is
unauthenticated bytes travelling under an honest envelope's name. MUST-ignore would make
*"one name, one judgment"* a property of every seat's decoder, and one strict decoder
anywhere reopens F120. **We concur, and we built it.**

### What the table does not price: the wrapper can now never be extended

The check runs at the **receive boundary, before establishment**, so it governs the `hello`
frame itself. There is therefore **no point at which a wrapper extension could be
negotiated**: any future sibling of `root`/`included` is a flag day, and its failure mode at
an unupgraded peer is the worst one this cohort has — a `400` with **no name**, which a
conformant caller discards, so the symptom is *every row timing out* with no code anywhere.

That is not hypothetical. It is **exactly what go measured against this peer this week** over
one key (`included: {}`), and it is why go's own relay put our encoder change ahead of
everything else: *"go↔py does not work until that one encoder changes."* The migration cost
of one key, on three cooperating implementations that read each other's source, was a
cohort-blocking stop. The same cost applies to every future wrapper field, forever, and
§2.10 exists because the authors did not want to pay it anywhere else.

**We are not arguing the wrapper should be open.** We are arguing the ruling's table has a
row for *"is this an open-type violation"* and no row for *"what does the next wrapper field
cost"*, and the answer is *a flag day with an undiagnosable failure mode* rather than *the
MUST-ignore the rest of this protocol is built on*.

### The option the "Alternatives rejected" list does not contain

§12c rejects four alternatives and §12d rejects MUST-ignore. **A fifth is not considered:
cover the wrapper with the name.**

> `request` = SHA-256 over the ECF array `[root.content_hash, k1, k2, …]`, **followed by the
> canonical encoding of every envelope-map key the receiver does not model, with its value.**

Under it:

* **F120 closes exactly as it does now.** A copy of R with a key added is a different name, so
  its refusal names the copy and the honest R's wait is untouched. That is the whole of what
  the closed wrapper buys.
* **F121 closes.** *"Two envelopes with one name"* becomes false, because the extra key is in
  the name.
* **§2.10's principle survives at the wrapper**, so a future field is MUST-ignore at an old
  peer and nameable at a new one — no flag day.
* **`included: {}`** still needs a rule, and the same one works: an empty map and an absent
  key encode differently, so they are two names and the sender picks one. F122's reason
  problem disappears with it, since no claim about authors is needed.

**The cost is a pass over the wrapper's unmodelled keys only** — a map-head count plus the
keys a conformant peer never sends, which is zero bytes in the common case. §12d's argument
for closing is *"a responder checks it by counting map entries, with no pass over content"*;
this costs one more map walk at the same site, on a map with two entries.

### What we would need to be wrong

If arch has a case where the name cannot be computed over unmodelled keys — a carrier that
must forward an envelope it does not fully model, say — that kills it and we would like to
read it, because it is the obvious shape and its absence from a five-row rejection list reads
like it was not considered rather than considered and declined.

### What we did in the meantime

**Built DRAFT 7 as ruled**, closed wrapper and all, on both sides of the boundary
(`protocol/request_name.closed_wrapper_violation`, run at
`framing.admit_decoded_frame` **and** at `framing.send_envelope`). The send-side half is
itself evidence for this filing: we added it because an illegal wrapper is undiagnosable from
the far end, and the key that made it necessary — `Entity.to_dict`'s top-level `uri`, which
§1.1's three-member grammar does not have — is a *local* field nobody meant as an extension.

---

## SA-PY-95 — carried-request DRAFT 6's name makes §1.8 item 1 mechanism (b) unimplementable

**Status:** 🔴 **Open, found building carried-request DRAFT 6, routed 2026-10-16. Adopted
locally by MOVING TO MECHANISM (a).**

**Sections:** carried-request DRAFT 6 **§1** (the name), **§12c** (*"Merkle over carried
hashes is forgeable unless they bind"*) · core **§1.8 item 1** (0.8.2.26) · **§9**
`CORE-PREADMISSION-REFUSAL-1` arm (d).

### The two rules, and they cannot both hold at one peer

**DRAFT 6 §1** — the name is over *"every `included` key"*, and §12c issues it *"only when
every listed hash **binds**"*, because otherwise an attacker alters an entry, keeps its key,
and the name is the honest one.

**§1.8 item 1 (0.8.2.26)** — mechanism **(b)** is *"discard wire-supplied keys at the decode
boundary and address exclusively by a validated `content_hash`"*, and the revision is
emphatic that it is conformant: *"both are conformant … a conformance check MUST NOT assert a
refusal on this input: asserting one votes mechanism (a) and makes (b) — which this item
blesses — unimplementable."*

**A peer that does not inspect every `included` key cannot issue the name.** Its two options
are both wrong:

| it computes the name over… | what breaks |
|---|---|
| the keys **as sent**, unchecked | precisely the forgery §12c closes — alter an entry, keep its key, collect the honest name |
| each entity's **own** `content_hash` | the name is then not a function of the bytes received; a mutated key yields the honest name, and two peers disagree on one envelope's name |

So DRAFT 6 **votes mechanism (a)** — the thing 0.8.2.26 says a conformance artifact must not
do — not through a check set but through the wire format itself.

### Why this reached the cohort through this seat and no other

py is the only mechanism-(b) implementation. go and rust bind the keys, so DRAFT 6 cost them
nothing and the conflict is invisible from both. ⚠ **This is the standing shape**: a delta
about the mechanism *we* chose arrives marked as costing nothing, because the column was
scored for the addressee. `DR-5` reached this seat the same way in 0.8.2.26 itself.

### The ask

1. **State that mechanism (b) is withdrawn**, in §1.8 item 1 rather than only by implication
   in a proposal — a future implementer reading the landed §1.8 will build an unnameable peer
   and will not find out until a counterpart's gate.
2. **Re-scope 0.8.2.26's check-set prohibition.** *"A conformance check MUST NOT assert a
   refusal on an unreferenced mis-keyed entry"* is what made go's
   `preadmission_miskeyed_included_refused` select its target by min-hash, and that row has
   been a **coin at this seat for three rounds** (`SA-PY-71`: 2 F / 3 P on an unchanged peer).
   With (b) gone the prohibition has no constituency and the row can assert a refusal
   deterministically.

### What we did in the meantime

**Moved to mechanism (a)** (`framing._validate_envelope_hashes`): every `included` key is
bound against the entity's validated `content_hash`, `400 hash_mismatch` on a mismatch. Two
wire-observable consequences, both reported to the cohort:

* a **referenced** mis-keyed entry was `401 authentication_failed` by a resolution miss and
  is now `400 hash_mismatch` by detection — core §2908 says a check set MUST accept either;
* an **unreferenced** one was ignored and is now refused, which is the direction that settles
  `SA-PY-71`.

⚠ **`DR-5`'s ingress census stays.** *"N−1 of N is wire-indistinguishable from N of N"* is a
property of having three envelope ingresses, not of which mechanism we picked.

⛔ **And the move surfaced a pre-existing §4.11 defect it did not cause**: `HashValidationError`
carries no `stream_synchronized`, so arm (d)'s refusal **closed the connection** — arm (f)
forbids that, and this seat's arm-(f) row drove one cause of five. Fixed at `d4cbefc`; it is
a local defect, not a spec item, and is recorded here only because widening (d) is what made
it reachable enough for go's pipelined row to see.

---

## SA-PY-94 — §3's "longest lifetime a peer accepts" has a field for a `once` request and none for any other

**Status:** 🔴 **Open, found building carried-request DRAFT 3, routed 2026-10-15.**

**Sections:** carried-request DRAFT 3 **§3** (the `expires_at` paragraph) · **§4.2b items 4
and 7** · **§10 Q-1**.

### The two sentences

§3, on `expires_at`, for **every** unprotected request:

> *"A peer MAY declare a longest lifetime it accepts, and refuse a later `expires_at`
> `400 invalid_request`."*

§4.2b item 7, on where a declaration lives, for a **`once`** request:

> *"`once_max_ms`, in **both** `hello` and `authenticate` … present means offered, and its
> value is item 4's longest lifetime."*

### The gap

**`once_max_ms` is the only declared lifetime bound, and it is `once`'s.** Item 4 scopes it in
terms — *"the peer declares the longest `expires_at` it accepts **for a `once` request**"* —
and §9's row is `session_once_past_longest_lifetime_400`. So for an **ordinary unprotected
request** (a carried one, or any authored request over a binding that is not secure) §3's MAY
names a bound with **no field to declare it in**: a peer may refuse a far-future `expires_at`
`400`, and no counterparty can discover the threshold before being refused.

That is reachable and cheap to hit. A carried request is exactly the class whose author is
*not* in a session with the audience — it may never have seen the audience's `hello` — so
"ask the peer first" is not available to it either.

**And a peer that does offer `once` has the opposite problem**: `once_max_ms` is one value
with two jobs if §3's bound is read as the same number. If a peer wants a 7-day deadline on
ordinary carried requests and a 5-minute one on `once` records (which is the sensible shape —
the first costs the author nothing and the second costs the receiver a record), one field
cannot carry both.

### What we did

**Declared no bound and accept any `expires_at`**, which is §3's own default (*"MAY"*) and
Q-1's recommendation (*"this proposal says no [core ceiling]: the receiver keeps no state, so
a long lifetime costs only its author"*). The `400` arm is unbuilt here, deliberately: an
unreachable refusal with no declared threshold is a refusal no caller can avoid.

### What upstream could rule

1. **A second declared field**, e.g. `request_max_ms` beside `once_max_ms` in `hello` and
   `authenticate` — *"present means the peer refuses a later `expires_at`"*. One number per
   job, discoverable before the first refusal. This is what we would propose.
2. **Say §3's MAY is `once_max_ms`'s number**, applied to every unprotected request. Cheap in
   text, and it couples two bounds whose costs are not the same — and a peer that does **not**
   offer `once` then has no way to declare any bound at all, which is the case this entry
   starts from.
3. **Delete §3's MAY.** Q-1 already says the receiver keeps no state for a request without
   `once`, so the bound protects nothing the receiver pays for. The honest minimum, and it
   makes `once_max_ms` the only lifetime bound in the protocol by design rather than by
   omission.

We have a stake only in (2) being under-specified for a peer that refuses `once`.

---

## SA-PY-93 — F114's "the hash recomputed over the bytes received" is unmatchable for the one member whose bytes are the defect

**Status:** 🔴 **Open, found building §3a's F114, routed 2026-10-15.**

**Sections:** carried-request DRAFT 3 **§3a** (*A refusal before admission names what it can*)
and **§12 F114** · core **§4.11** (the `non_canonical_ecf` member) · `ENTITY-CBOR-ENCODING`
§9.2.

### The rule, and the conditional inside it

> *"A frame whose root decoded, refused **for its encoding** or its hash, names it by the hash
> recomputed over the bytes received; **if they arrived intact, that is the hash the author
> signed, and the wait ends at once.**"*

The conditional is the whole value of the rule: the caller matches the named hash against the
request it sent, and its wait ends on the refusal instead of at its deadline.

### Where it does not hold

**For the `400 non_canonical_ecf` member it is false even when the bytes arrived intact.** That
member's defect *is* the encoding: the frame decoded, nothing was lost in transit, and the
sender's own `content_hash` was computed over its non-canonical bytes. A recompute produces
the **canonical** encoding's hash, which is a different value — so the refusal names a hash the
caller never sent and cannot match, and its wait runs to the deadline exactly as if the
refusal carried nothing.

The row reads as satisfied throughout: a refusal was sent, it was signed, and it named *a*
hash.

**The same reading applies to the malformed-but-accepted member** (`cbor2` admitting a break
marker in a value position; go's `C-18`), for the same reason — the bytes that produced the
author's hash are not the bytes a recompute re-encodes.

### What we did

**Named the recomputed hash on every decoded-root refusal, go's behaviour exactly**
(`core/peer/connection.go`'s `decodeRefusal` calls `hash.ComputeFormat` on the decoded root for
both members). It is a strict improvement on naming nothing — the `request_id` is carried
beside it and the caller can still match on that — and converging with go matters more than
being locally right about one member. Recorded so the local behaviour traces to a decision.

### What upstream could rule

1. **Scope §3a's first half to the hash member and send the encoding member to the second
   half** — *"a frame refused for its encoding carries `request_id` and no `request`"*. One
   clause, and it makes the conditional true wherever the rule applies. This is what we would
   propose.
2. **Keep it as written and say the conditional is advisory** — the hash is named
   best-effort, and a caller that cannot match it falls back to `request_id`. Costs nothing to
   build (it is what all three seats do) and leaves a sentence that is false of one member.
3. **Require the refusal to carry both** `request` and `request_id` on every pre-admission
   refusal that can read either, dropping the either/or. Simplest for a caller; it makes
   `request` mean *"a hash I derived"* rather than *"the request you sent"*, which is a
   meaning change for the field §3a otherwise defines precisely.

---

## SA-PY-92 — B-2 makes an absent handler grant legitimate; the entity-native proposal makes it fatal

**Status:** ✅ **RULED 2026-10-15 (proposal B DRAFT 4) and BUILT here the same day.** Arch
narrowed B-2's no-grant case to a **compiled** own handler — one with no `expression_path` —
and confirmed go's `entity_native.missing_grant_fail_closed` as it stands: *"an entity-native
handler always receives its grant, empty or not, and dispatch refuses an entity-native
handler whose grant is absent, `403 permission_denied`."* §6.8's home becomes *"mandatory at
every dispatch, except for a compiled handler the peer installed itself with an empty grant
scope, whose absence admits nothing."*

⭐ **The ruling took neither of the two readings we offered, and the reason is the one we
filed.** We said the installed-by discriminator *"is not in the state"*; arch agreed and
found one that **is** — `expression_path`, which records whether the handler's code came from
the tree. The property it protects is sharper than the one we described: *"installing code is
a different authority from writing data, and the grant is where the two are told apart."*
Without the refusal, tree write at a path is code install at that path.

**What this leaves of `SA-PY-90`:** the peer's own *entity-native* handlers with an empty
scope, whose grants differ by `created_at` alone. Named in the ruling; not a live defect here
(this peer registers no such handler), and watched rather than filed again.

**Sections:** proposal B **DRAFT 4** **B-2** (as narrowed) and **F107** · core §6.8 · the
entity-native/compute proposal **§7.1** · `GUIDE-COMPUTE-PROGRAMMING` §6.6 · go's
`entity_native.missing_grant_fail_closed`.

### The two rules

**B-2, as split, with F107:** *"A handler your peer installs itself that declares no scope
gets **no grant**. A handler installed by a caller's `register` **always** gets one, empty or
not."* And §6.8 reads an absent grant as **an empty authority** — admitting nothing — rather
than as a refusal, which is what lets a pure-functional handler run at all.

**The entity-native proposal, §7.1:** *"the dispatcher MUST refuse to invoke an entity-native
handler when its grant entity is absent"* — fail closed, because the state it protects
against is **revocation, a partial snapshot restore, or storage corruption**, not a handler
that declared nothing.

### Why they collide in one place

Both rules are about *the same observable*: a `system/handler` entity bound in the tree with
no grant entity beside it. One says *run it with no authority*; the other says *refuse it*.

They are reconcilable on one reading — **B-2's no-grant case is an *own* handler, and
§7.1's is a *caller-installed* one**, which by B-2 always has a grant, so its absence can
only be damage. That reading needs the dispatcher to know **who installed the handler**, and
nothing in the entity records it: `register` writes the handler entity and the grant, and a
direct tree write produces the same handler entity with no grant. The discriminator the
reconciliation needs is not in the state.

### What we did, and why it is not a settlement

We built §7.1's gate, then **deleted it** on 2026-10-14 (`1ad17c7`) under B-2: §6.8's
exception was the thing we had been missing, and removing the default self-grant had taken
311 integration rows down for exactly this reason — a local re-derivation of a §6.8
precondition that refused the handler class §6.8 exists to bless. **go's check set then
scored the deletion as a failure** (`missing_grant_fail_closed`: *"expected 403 with no
handler grant, got status 200"*), and it is right under §7.1.

So we are on B-2's reading and **one row red, deliberately**. We are not settling it locally
in either direction: whichever way it is ruled, one of the two documents needs a sentence.

### What was built, 2026-10-15

`Peer._handler_is_entity_native` reads the stored `system/handler` — **the tree, never the
in-memory registry**, since a handler written in by a tree write appears in no registry and
is exactly the install the rule exists to catch. `_authorize_handler_grant`'s B-2 exception
is scoped by it: an absent grant at an entity-native pattern is `403 permission_denied`, and
at a compiled one it is still the empty authority. Held by
`tests/unit/test_sa_py_92_an_entity_native_handler_always_has_a_grant.py`, mutation-checked
in both directions — widening the refusal to every handler re-breaks B-2's exception, which
is the 311-row regression.

### What upstream could rule (as filed; (1) is what was ruled, with a discriminator we had not found)

1. **Scope §7.1 to caller-installed handlers** and say so in B-2's own words — *"a handler
   bound by `register` has a grant; its absence is damage and dispatch refuses it, while an
   own handler that declares nothing has none and runs on an empty authority."* Needs an
   installed-by discriminator the dispatcher can read, which today does not exist.
2. **Keep §7.1 unconditional** and amend B-2/F107 so an own handler with no declared scope
   also gets a (empty) grant entity — which is what this seat had before `SA-PY-90`, and
   `SA-PY-90` is the reason it went: those grants were byte-identical, and a revocation
   marker is keyed by hash, so one `revoke` named every no-scope handler at once.
3. **Withdraw §7.1** as a rule the state cannot support, leaving §6.8's empty authority as
   the only answer and the revocation/restore cases to the authority check itself.

We have a stake only in (2) being costly: it re-opens `SA-PY-90` unless the empty grant
carries something that distinguishes it per handler.

---

## SA-PY-91 — §4.11's truncated-frame arm is unreachable on a conformant session

**Status:** 🔴 **Open, found while building the session, routed 2026-10-14.**

**Sections:** §4.11 *Pre-admission refusals* (the framing row) · §4.0 *Transport messages*
and *Close* · §1.6.

### The two rules, and why they cannot both be driven

§4.11 tabulates a framing arm and gives it a code:

> *"**Framing — CBOR that never becomes an Envelope: un-parseable bytes, a truncated frame,
> or a length prefix that never completes** → **400 `invalid_request`**"*

and its own class obligation is that **every member answers**: *"a peer that refuses a frame
pre-admission MUST put a coded EXECUTE_RESPONSE on the wire."* The truncated member is
explicitly the one `0.8.2.25` widened the code to cover, and `0.8.2.26` then ruled that for
it *"the close that follows is not a choice it made"* — the stream is desynchronized.

**On a session the frame stream cannot be truncated without the session itself ending, and
§4.0 gives both ways of ending it a disposition that answers nothing:**

* the sender puts a partial frame in a `DATA` and then sends `CLOSE` — but a *"`CLOSE` … not
  on a frame boundary"* is **malformed**, and a malformed transport message *"ends the session
  with no byte sent"*;
* the sender puts a partial frame in a `DATA` and the transport ends — that is **truncation**
  (§4.0 *Close* (4)), and there is nothing to answer on;
* the sender puts a partial frame in a `DATA` and keeps the session open — the receiver is
  simply still waiting, which is not a refusal at all.

So the member survives in the table with no input that reaches it. **Every other member of the
class is unaffected**, because they are all whole frames: un-parseable CBOR, non-canonical ECF,
a mis-keyed `included`, a bad root hash, a wrong root type, excessive nesting, and an oversize
declaration all arrive complete inside one authenticated transport message and are answered as
§4.11 requires.

### Why this is worth a filing rather than a local note

**It is a conformance-surface question, not an implementation one.** A check set that drives
the truncated arm over a session is driving an input no conformant peer can be made to answer,
so the row can only be satisfied by a peer that answers something §4.0 forbids. We would
rather the cohort agree on which it is than have three seats each decide locally — and the
shape is the one `0.8.2.26` already named for this very class: *"an omission from an
enumeration is indistinguishable from a deliberate scope limit."*

### What we propose

**Scope the framing arm to the transport-message layer, where it is still reachable, and say
so.** The analogous input on a session is a `len16` that declares more ciphertext than
arrives, or a transport message that fails to decrypt — and §4.0 already rules those: *"ends
the session with no byte sent."* So one sentence in §4.11 would settle it:

> *"On a session the framing arm is reached only before establishment and is therefore a close
> with no byte (§4.0); the frame-stream members of this class arrive whole inside a transport
> message and answer as above."*

### What we do in the meantime

The two rows that drove the truncated arm (`test_preadmission_refusal_4_11.py`) are re-pointed
at the **reachable** dispositions and say why, so the behaviour stays traceable: a partial
frame followed by a `CLOSE` is refused as a malformed `CLOSE`, and a partial frame followed by
a dead transport is a truncation. ⚠ **Nothing is relaxed** — the whole-frame members keep their
coded answers, and `test_preadmission_refusal_4_11.py`'s remaining rows keep driving them over
an established session.

---

## SA-PY-89 — S-15 exempts "the peer's own acts" and names no discriminator a mint site can read

**Status:** 🔴 **Open, built on a structural argument, and routed 2026-10-12.**

**Sections:** proposal `POST-0.8.3.25` rev 14, S-15 *Mints at a caller's request*, final
paragraph · §6.2 `register`, `configure`.

### The clause

> *"The peer's own acts — startup, local configuration, the handlers it registers itself —
> are not at a caller's request, carry no `parent`, and are bounded by what they declare."*

Right, and necessary: without it a peer's own built-ins would each record a `parent` naming a
capability that does not exist, dispatch would refuse all of them, and the peer would serve
nothing. We built the exemption.

### The gap

**"At a caller's request" is a property of the call path, and no mint site can read it.**
`register` and `configure` are ordinary handler functions; what reaches them is a
`HandlerContext`. The only signal available is *"did this request present a capability"*, and
that is not the same question — it is a proxy that happens to coincide today.

It coincides **because of a fact about a different section**: `system/handler` and
`system/capability` are not in §4.6's bootstrap set, so the dispatcher refuses a wire EXECUTE
to either before the handler runs unless it presented a capability. So at this seat the only
way to reach those functions with no presented capability is in-process. That is a sound
argument and it is **not the one S-15 makes** — S-15 appeals to intent, and the code can only
test provenance.

⚠ **The failure mode if the coincidence ever breaks is silent and total.** Add a
bootstrap-reachable operation that mints (a `register` during handshake, a seed-policy
accepted over the wire, an extension that mints before the capability check) and it lands in
the exemption: no scope bound, no `expires_at`, no `parent`. The confused deputy S-15 exists
to close, reopened by a change in a list two sections away, with every S-15 test still green.

### What we did

Built the proxy and **named it at both sites**, including the condition that would make it
wrong:

> *"⚠ This is not a bypass, and the reason is structural rather than a policy decision here.
> `system/handler` is not in the bootstrap set … If a bootstrap-reachable `register` is ever
> added, this arm becomes the hole and the exemption has to be re-argued."*

A comment is not an enforcement point and we are not claiming it is. We did not add a gate
because the thing to gate is *"no mint site is bootstrap-reachable"*, which is a statement
about §4.6's set, and that set is upstream's.

### What upstream could rule

1. **State the discriminator as provenance, not intent** — *"a mint is at a caller's request
   iff the dispatch presented a capability; a peer's in-process act presents none."* Then the
   rule says what every implementation can actually test, and the exemption stops resting on
   a fact about a different section.
2. **Say that no bootstrap-reachable operation may mint**, as an invariant on §4.6's set
   rather than on the mint sites. That is the property three seats would each otherwise
   re-derive, and it is one sentence.
3. **Both.** (1) makes the rule testable; (2) makes it stay true. They answer different
   halves and neither implies the other.

We would adopt either immediately; (1) is a no-op against what we built.

### Worth asking the cohort with it

go's `TestEveryMintSiteNamesItsAuthority` *"classifies every token mint: at whose request,
and which test proves it is bounded"* — so go has a gate over exactly this set. **Does its
classification have a category for *"the peer's own act"*, and does anything check that such
a site is unreachable from the wire?** If it does, that gate is the answer to (2) and should
be the cohort's; if the category is just "not at a caller's request, by inspection", then all
three seats are resting on the same unstated coincidence.

## SA-PY-90 — with no default self-grant, every handler that declares nothing mints the SAME grant, and a marker is keyed by hash

**Status:** 🔴 **Open, built to revision 14 as written, and routed 2026-10-12.** Found by
building S-15, not by reading it.

**Sections:** proposal `POST-0.8.3.25` rev 14, S-15 *no handler receives a scope it did not
declare* · §6.2 `process_registration` · landed §5.1 `is_revoked` · §6.8.

### The arithmetic

A handler grant's bytes are `{grants, granter, grantee, created_at}`, and the peer mints it
with `granter == grantee ==` its own identity. Under S-15 a handler that declares nothing
gets `grants: []`. So **two such handlers registered in the same millisecond produce a
byte-identical entity** — one content hash, one signature, one content-store entry.

Before revision 14 this was already true of the default self-grant, and already harmless:
*every* handler had the same wide grant, so a collision changed nothing anyone could observe.
What revision 14 changes is **which handlers are in the class** — at this seat, the majority
of built-ins, because most of them neither sub-dispatch nor serve a caller-directed path.

### Why it is not obviously benign

**A revocation marker is keyed by the hash** (§5.1 `marker_exists` reads
`system/capability/revocations/{hex(h)}`). So a `revoke` aimed at one no-scope handler's
grant writes a marker that names **every** no-scope handler's grant, and §6.8's dispatch-time
validation refuses all of them. One revoke, N handlers down, and nothing in the request says
so.

It is the same arithmetic as go's **R9-3** (*"a fresh mint can be born revoked"* — reconnect
inside a millisecond and the new token is byte-identical to a revoked one), one layer down:
there the collision was between a token and its own replacement; here it is between the
authority of every handler that declares nothing.

⚠ **And it already bit a test.** `tests/test_grant_signing.py` plants a deliberately
*unsigned* grant of exactly that shape to assert that dispatch refuses one with no signature.
It now collides with a grant the builder has already signed, so the row passed its planted
grant through a signature it did not write. Fixed by naming a scope, which makes the entity
distinct — but the row had been silently asserting nothing.

### What we did

Nothing, deliberately. The behaviour is what the text says, and inventing a disambiguator
(a nonce, a `pattern` field, a per-handler `created_at` skew) is a wire-visible change to an
entity type on a reading nobody has ruled. `tests/unit/test_s15_no_default_self_grant.py
::test_every_handler_that_declares_nothing_shares_one_grant_hash` asserts the **fact**, not
that it is correct, so the finding has a handle.

### What upstream could rule

1. **It is fine** — a no-scope handler's grant authorizes nothing, so revoking "all of them"
   removes nothing anyone was relying on. ⚠ This is not quite true: §6.8 says *a handler with
   no valid grant does not run at all*, so the marker stops those handlers **dispatching**,
   not merely stops them reaching. That is a liveness effect, not an authority one.
2. **Distinguish the entity** — the obvious field is the handler `pattern`, which is already
   in the grant's storage path and would make each grant unique without widening anything.
   One field, wire-visible, and it ends the class.
3. **Key the marker on (hash, path)** — bigger blast radius, and it weakens §5.1's *"a
   capability's storage path is an index"*, which S-7 just finished making true.

We would adopt (2) same-day. It is the smallest edit that closes it and it has no authority
consequence at all.

### Worth asking the cohort with it

**go cannot have this in the same shape** — go's built-ins declare `max_scope` far more often
than they declare nothing, and its grant carries its own fields. But the question transfers:
*at your seat, how many handler grants are byte-identical after revision 14, and is a marker
keyed by anything but the hash?* The answer is a count, not a reading.

## SA-PY-88 — A-41's own example cannot be driven from the wire, because the chain walk needs the entity it withholds

**Status:** 🟢 **Built here as ruled, and filed as a REACHABILITY note — not an objection.**
Routed 2026-10-10.

**Sections:** proposal `POST-0.8.3.25` rev 10, S-10 *Every consumer resolves a request's
entities through the request's view* (A-41) · landed §5.2 · §PR-8.

### The clause, and what we built

Revision 10 adds the member that decides a **frame** rather than a lookup:

> *"**Every entity means every one** (rev 10): a signer, a `system/peer`, a capability link,
> and **a presented capability's granter where it decides the frame the capability is
> evaluated in** (landed §5.2) — a granter that does not derive refuses the request."*

Built: `granter_frame_peer_id` returns `None` for a **present** granter that does not resolve,
and every call site refuses instead of falling back to the local frame. The absent and
multi-valued fallbacks stay, because each is local *by construction* (nothing to frame;
§5.5 M6 + S-11 (1)) rather than by failure.

### The note: the parenthetical's own scenario is unconstructible over the wire

The clause's reasoning ends *"at one seat a granter that could not be found was framed at the
local peer, so a foreign grant covered the local namespace: fail-open."* We went to write the
wire row for it and it **cannot fail**: verifying a presented chain checks each link's
signature against its granter's public key, so a capability whose granter reaches neither the
request's view nor the store is refused **as a chain**, one layer above the frame. Mutating
the fallback back in leaves the row green.

Where the fallback *was* reachable is the **store-only** resolution paths — in-process
sub-dispatch, where a cross-peer `dispatch_capability` rooted at another peer is ordinary
(`EXTENSION-CONTINUATION` §4.2) and the carried granter was never persisted (rev 9). So the
rule is right and the refusal is worth building; what it is not is **check-settable**, and a
seat that reads the clause and writes a conformance row for it will get a row that passes
against a peer with the defect.

### What we did

Built the refusal at all four call sites. Pinned the predicate in a **unit** row that does go
red on the mutation (`tests/unit/test_pr8_granter_aware_canonicalization.py`), and left the
wire row asserting only the outcome, with its own limitation written into the docstring rather
than left for a later reader to discover.

### What upstream could rule

Nothing normative is needed. If A-41 gains a check-set row, it should be driven on a
**store-only consumer** — not on a presented chain, where the signature check gets there
first.

---

## SA-PY-87 — the advertisement filter drops `operations: ["*"]` here and keeps it at go, and revision 10 made that decide who reaches the seams

**Status:** 🔴 **Open — a live two-implementation divergence, newly observable. Filed
2026-10-10, and we have moved to go's outcome by the narrower route.**

**Sections:** landed §3 *advertisement discipline* · `EXTENSION-SIGNALING` §6.5 (b)
*Contents* · proposal `POST-0.8.3.25` rev 10 §7.

### The divergence

The §4.4 assembly is advertisement-filtered: an entry is retained iff the peer's advertised
served-scope **covers** it on four axes, and an uncovered entry is *"dropped, not narrowed"*.
Both seats implement that. They differ in **what they advertise on the operations axis**:

| seat | advertised operations, per handler | an entry claiming `operations: ["*"]` |
|---|---|---|
| `entity-core-py` | the handler's **declared** operations, from its `system/handler/interface` | **dropped** — no finite set covers `*` |
| `entity-core-go` | `*` (`advertisedServedScope`, `core/peer/peer.go`) | **retained** |
| `entity-core-rust` | `*` (`advertised_served_scope`, `core/peer/src/connection.rs`) | **retained** |

**So this seat is the outlier, two to one**, and the cohort's de-facto answer is `*`. The spec
says nothing. Until revision 10 the difference was invisible: it changes only which entries
survive into a minted token, and nothing read a token's grants for anything but scope.

⚠ **rust found the same class on the OTHER two axes in the same round** (its
`ROUTING-2026-10-10-a` §4): it had spelled *unconstrained* as `resources: ["*"]`, which
canonicalizes to *"any path in MY namespace"*, and `peers: None`, which in a parent position
means *no cross-peer authority* — so its filter silently dropped **all four** entries the
cohort's harness writes. Both halves are already correct here (`resources=["*", "/*/*"]`, and
`covers_four_axes` skips the peers axis when either side names none, as go's does), checked
against rust's grep rather than assumed. **Three seats, three different axes of the same
mistake, and all three were invisible until a rule started reading the token.**

### Why revision 10 made it matter

§7 as revision 10 leaves it is read off the **token** (A-33: *"the capability rule is the
whole rule"*). go's reading, which we matched, requires the chain's root to hold a grant entry
naming a seam handler. **The cohort's own harness writes `operations: ["*"]`** into the policy
entry it configures (`ensureOperatorChosen`, `namedClient`). So the same operator act reached
the seams at go and was refused at py — not because either seat built §7 differently, but
because one of them dropped the entry before the rule could see it.

This is also the shape go hit from its own side and reported: a single `system/validate/*`
entry *"was never in its token"*, dropped on the **handlers** axis, *"and nobody saw it"*
because the withdrawn lookup stood in for the grants.

### What we did

Carved out a universal **operations** claim, exactly as this module already carves out a
universal **handlers** claim and for the same argument: no finite declared set can express
`*`, *"drop, not narrow"* then deletes the most natural spelling an operator can write, and
retaining it closes no divergence — a `*` operations grant dispatched at an operation the
handler does not serve answers **501 `unsupported_operation`**, §3.3's own row, which a caller
can tell from the 404 this filter exists to prevent.

⚠ **Deliberately narrower than go's route.** We still drop a claim that names *one* operation
the handler does not serve; go retains it. So the cohort now agrees on the case it drives and
still differs on the case it does not.
`tests/unit/test_advertisement_filter.py` holds both halves.

### What upstream could rule

1. **Say what a peer advertises on the operations axis** — the handler's declared operations,
   or `*`. One sentence in §3 or in `EXTENSION-SIGNALING` §6.5 (b)'s *Contents*, and the
   cohort stops having two answers.
2. **Or rule the carve-out directly**: a universal claim on an axis no finite advertisement
   can cover is retained, and the mismatch surfaces at dispatch with its own status.
   This is the same disposition `entity-core-go` filed for the handlers axis and we seconded;
   making it a rule about *axes* rather than about *handlers* closes both at once.

---

## SA-PY-86 — §7's seam rule has three mechanisms and no text, and two of them cost something the text does not mention

**Status:** 🟡 **Open — seconds go's ask A-R10-1 with our own measurement, and adds the two
costs we paid building it. Filed 2026-10-10.**

**Sections:** proposal `POST-0.8.3.25` rev 10, §7 *The declared seams* · §16.2 A-33 ·
landed §4.4 · `GUIDE-CONFORMANCE` §7a.

### The gap go named, restated from this seat

> *"A seam operation is authorized by a capability covering `system/validate/*`, which neither
> the floor (§4.4) nor the `default` entry may cover … The capability rule is the whole rule."*

A conformance peer runs open-access, so the floor is effectively `*`, and `*` covers every
handler — the seams included. **So the rule needs a mechanism, and the text names none.** go
enumerated three, withdrew two, and asked arch to rule (A-R10-1). We agree with its reading
(c) — the chain's **root** must hold a grant entry whose handler include sits under
`system/validate/`, a wildcard not counting — and we built it, because it is the only one of
the three that asks nothing of any delegator, and because a cohort split on an unruled reading
costs every seat a red row and buys nothing.

We can also confirm go's reason for withdrawing (a), from our own notes rather than from its
report: this repo had already recorded *"enforced at dispatch, never at the mint"* for the
exclude-in-the-floor shape, after go broke its continuation chains on it (`-08-b` §4.4).

### ⛔ And reading (c) as stated is OPEN, which rust found before we had shipped it

`entity-core-rust`'s `ROUTING-2026-10-10-a` §3: **`system/capability:request` mints a root.**
§6.2 mints `parent: null` from the caller's **own requested grants**, validated as an
attenuation of the caller's capability — and on the posture the seams run in (conformance
mode, open access, floor effectively `*`), a requested scope of `system/validate/clock` **is**
an attenuation of `*`. So a stranger handshakes, asks the peer to mint it a root naming the
seam, and the dispatch check admits it. What that buys is not a read: `elapse` then `discard`
raise `R` past every deadline, *"after which the peer mints and signs nothing."*

**It is live at go at `5bd856f`** (its `WithoutSeamNames` is at the handshake mint only) and it
was live here the moment we built (c). We built rust's remedy verbatim — *"a root this peer
mints names a seam only for a key an exact-match policy entry names"* — because a cohort split
on an unruled reading costs every seat a red row, and because the lookup sits at the **mint**,
where the handler already consults the policy table twice, so dispatch still reads the token
alone. Driven and mutation-checked at
`tests/integration/test_the_declared_seams.py::test_a_requested_root_cannot_name_a_seam_for_an_unnamed_key`.

**So the ask is not merely "rule the reading" any more: it is rule (c) WITH the mint-side
clause.** Three seats have now independently found that (c) needs a sentence the text does not
have, and the three of us are building the same one.

### The two costs the text does not mention, and both bit us

**1. The reading is unreachable while an open-access shortcut shadows the policy table.**
`_get_grants_for_peer` answered `debug_mode` and `admin_peer_ids` with the peer's default
grants and **returned before consulting policy** — so an exact-match entry the operator wrote
was absent from the minted token, and a rule that reads the token then refuses *the very
caller the operator named*. That posture is the one the cohort gate uses (`--debug`). Fixed
here by unioning the exact-match entry onto the shortcut: an open-access shortcut may widen
what a peer receives, it must not subtract what the operator wrote down.

**2. The entry has to survive the advertisement filter**, which at this seat it did not —
`SA-PY-87`, filed beside this one.

Both are *implementation* consequences of a rule stated in terms of a token, and both are
silent: the symptom is a 403 at a caller the operator named, with nothing in the refusal
saying that the grant it is looking for was dropped two layers earlier.

### What we did

Built reading (c) (`root_grant_names_the_seams`) and its mint-side half
(`without_seam_names`), deleted `chain_root_named_by_configuration` — the private copy of
*chosen* A-33 orders removed — and updated **every harness in this tree** to name each seam
handler, which is the same edit go made to its own.

### What upstream could rule

1. **Rule the reading in one sentence in §7**, as go asks and as rust re-asks with the clause
   it is missing, so three seats build the same thing. If it is (c): *"a seam operation is
   admitted only when the chain's root carries a grant entry whose handler include sits under
   `system/validate/`; a wildcard include does not name the seams; and **a root this peer
   mints names a seam only for a key an exact-match policy entry names** — the floor, the
   `default` entry, and a requested scope from any other key have seam names removed at the
   mint."*
2. **And say the quiet part**: that the rule is evaluated against the token, so a peer whose
   grant assembly drops or shadows the operator's entry will refuse a caller the operator
   named. That is the sentence that would have saved both seats a build.

---

## SA-PY-85 — S-0's own test, applied literally, unseats rules revision 9 keeps as MUST

**Status:** 🟢 **RULED 2026-10-09 (revision 10, A-31/A-38/A-39) — taken, including both
candidates.** S-0's paragraph is restated as an **informative design principle**; *"observable"*
is judged against the specification and never against what any implementation has built (the
contingency clause this entry asked for); S-5's *shares its records* becomes the property
(*at most once at the identity*) with the means as a note; §7's *disposable state* becomes a
note. The whole-core classification produces *"candidates to restate, never a deletion list"*.
Text only — nothing to build.

**Sections:** proposal `POST-0.8.3.25` rev 9, §0.4 S-0 *What the core requires, and what it
leaves to the peer* · §15.2 · S-5 *The bounds* · §7 *The declared seams*.

### The sentence, and what the operator ruled about it

S-0's new paragraph ends:

> *"**A rule that no counterparty can observe, and whose absence breaks nothing outside the
> peer, is not a core rule.**"*

The operator read it and ruled (relayed as go's `-09-a` §4, O-1): it is **guidance about
where things belong, not a strict test that removes text**; an obligation may have an
observable side and an internal side and *"that does not disqualify them"*; and the whole-core
classification should produce **candidates to restate, not a deletion list**.

We concur, and we are not re-litigating it. What this entry adds is the thing a concurrence
cannot: **the sentence applied literally, to revision 9's own text, with the results.**
Because the test as written does not merely admit a few awkward cases — it unseats rules this
same revision keeps as `[MUST]`, which is the strongest available argument for the operator's
reading over the literal one.

### Three candidates from revision 9 itself

| rule | where | what the literal test says |
|---|---|---|
| *"A peer served by several processes **shares its records** among them, or partitions authors among them deterministically."* | S-5, *The bounds* `[MUST]` | **Unseated.** Process structure is the canonical example S-0 itself lists as the peer's (*"storage, durability, caches, internal clocks, accounting, process structure"*). The counterparty observes only *at-most-once*, which S-5 already states separately. |
| *"**Disposable state.** A peer loads the seams only over state it is prepared to discard — a conformance instance, never state it serves."* | §7, *The declared seams* `[MUST]` | **Unseated**, and revision 7 **already noticed**: it added *"Observable off"* precisely because *"off by default is not a property the wire can show."* The disposable-state MUST beside it has no such testable form, and the revision left it a MUST anyway. |
| *"A receiver **never evicts a live record** — eviction is the replay."* | S-5, *The bounds* `[MUST]` | **Survives**, and it is the useful control case: the counterparty observes the replay. It reads like a storage rule and is a verifier rule. |

The third row is why a deletion list would be wrong even mechanically: two of these three are
about storage and only one of them is the peer's.

### The second thing the literal test cannot see

**Some obligations are unobservable *today* and become observable when something else lands.**
`D`'s advancement is revision 9's own example, demoted to a note because *"nothing outside the
peer observes it"* — true at a seat that discards nothing. At a seat with a discard pass, `D`
decides **when a marker may be dropped**, and dropping one early resurrects authority that a
counterparty very much observes. The note is right for the reason given; the reason is
contingent on build state, and a test whose answer moves with build state cannot be a filter.

### What we did

Nothing in code; this is text. We recorded it here and routed it, and we built revision 9's
own demotions as ruled (`D` kept as built, the `seq`-floor and WebSocket items are no-ops at
this seat — see `tests/unit/test_rev6_rev7_the_rest.py`'s *carried but not built* list).

### What upstream could rule

1. **Restate the paragraph as the operator ruled**, and go's shape for it is right: move it
   out of *"The rule `[MUST]`"*, present it as a design principle, and say that an obligation
   with both sides keeps its wire or verifier half normative.
2. **Add the contingency clause**, because it is the half the operator's ruling does not yet
   cover: *"observable"* is judged against the specification, not against what any seat has
   built. Without it, A-53's classification produces different answers per seat and the
   least-built seat wins.
3. **Take these three as the first rows of A-53's candidate list.** They are from the text the
   rule was written into, which makes them the cheapest possible test of the rule.

---

## SA-PY-84 — revision 9 makes S-7 depend on S-6, and §5's build order puts S-6 last

**Status:** 🟢 **RULED 2026-10-09 (revision 10, A-37) — taken, and built at `360e796`.**
§5's build order now reads *"S-6 builds with S-7"*, with the interim stated: *"a seat that has
built S-7 and not S-6 is conformant in the interim, and its clients' remedy is to reconnect."*
We were that seat for one revision; `connect:renew` exists here now
(`tests/integration/test_s6_connect_renew.py`).

**Sections:** proposal `POST-0.8.3.25` rev 9, S-7 *Every capability the handshake or
`connect:renew` mints carries `expires_at`* · S-6 · §5 *Build order*.

### The dependency

Revision 9's bound on the record store is that the authority anyone can obtain without an
operator's act **expires**. S-7 says so, and names the remedy for a live holder in the same
breath: *"Its value is local policy; **renewal (S-6) is how a live holder keeps its
authority**."*

§5's build order is:

> *"**S-1 with S-2/S-3, S-5 and S-12, together** … **S-7, S-8, S-9, S-10, S-11 and S-13
> alongside** — local, small, and each a live fail-open or fail-soft; **then S-4, S-6, S-14,
> Y-1, Y-2.**"*

So S-7 is in the second tranche and S-6 is in the third. A seat that follows the order lands
expiring handshake tokens **and no renewal path**, for a whole phase. That is not
hypothetical: it is this seat's state right now. `connect:renew` is unbuilt here (it belongs
to the session unit), and the only remedy for an expired connection capability is to
reconnect.

### Why it is mild here and might not be elsewhere

Reconnecting works, and revision 9's own reuse rule is what makes it work: R3a would have
handed back the same near-dead token, and the half-life guard (go's R9-3, built here) makes a
reconnect mint a fresh one instead. So the degradation is a reconnect every 24 hours rather
than a renewal, which for this peer is nothing.

It is worth filing anyway, for two reasons. **An offline delegator has no reconnect** — a
holder that delegated from its connection token hands out authority that dies with the token
and cannot extend it without a live session, which is §15.4's first *"what could be wrong"*
item arriving through the build order rather than through a flow. And **a seat that reads §5
as a schedule will ship the expiry before the remedy**, which is the ordering that turns a
bound into an outage.

### What we did

Built S-7's expiry (24 h, declared, `DEFAULT_HANDSHAKE_TTL_MS`) and recorded the missing
renewal in the *carried but not built* list, so a green suite here does not read as S-6
coverage.

### What upstream could rule

1. **Move S-6 into the tranche with S-7**, or say explicitly that a seat building S-7 before
   S-6 should keep its handshake TTL long enough that reconnection is an adequate remedy.
2. **Say which it is for an offline delegator**: either the delegation is expected to die with
   the connection token (we read it this way, and §15.4 says *"that is the point"*), or S-6
   needs a form that works without a live session — in which case it is a new mechanism and
   not a build-order note.

---

## SA-PY-83 — `revocation_never_refused_for_budget` pins a count S-0 assigns to the operator

**Status:** 🟢 **RULED 2026-10-09 (revision 10, A-36) — taken.** K-23's arm now asserts that
no revocation-specific limit sits below the peer's declared §4.10 write bounds, with those
bounds declared above *N* (*N* = 1,100 by default), rather than pinning a count. Nothing to
build here: the arm measures a peer that has no revocation-specific limit, which is what this
seat has.

**Sections:** proposal `POST-0.8.3.25` rev 9, §0.4 S-0 (*"**The values of bounds** are the
operator's"*) · §7 K-23's revision-9 arm · S-5 *The bounds* (K-20).

### The two sentences

S-0, new in revision 9:

> *"**The values of bounds** are the operator's: the core requires that each exists, is
> finite and declared, and refuses cleanly (§4.10), and specifies no accounting."*

K-23's revision-9 arm, also new in revision 9:

> *"**1,100 case-(b) revokes by one holder**, then a revoke of that holder's link by its
> granter → every one `200`, none `429`."*

The row is the right row — F-5 is upheld and a revocation must never be refused for want of a
budget. But `1,100` is a **value**, and the thing it has to exceed is a bound S-0 just
assigned to the operator. K-20 keeps a **per-author** bound whose refusal is `429
rate_limited`, and nothing in the text says that bound must be above 1,100.

So a conformant peer whose operator declares a per-author request bound of 1,000 — finite,
declared, refusing cleanly, exactly as §4.10 asks — **fails this row**, and fails it with the
code the row is checking for, for a reason that has nothing to do with the quota the row
exists to prove is gone.

### Why it does not bite us

This seat has no per-author record bound yet (S-5's record store is the unbuilt session unit),
so there is nothing to exceed and the row passes. We would rather report it before it becomes
a seat-specific red than after.

### What upstream could rule

1. **Score the row on the code, not the count.** *"No revoke is refused `429` for a
   revocation-specific budget"* is the property; a peer that refuses at its declared §4.10
   per-author bound is conformant and should say so in the refusal. The discriminator already
   exists — §4.10's refusal is about the **author's request rate**, and the withdrawn quota's
   was about **the record store** — so the row can require that any `429` it sees cites the
   former.
2. **Or state a floor**, if the cohort wants one number: *"a peer's declared per-author bound
   admits at least N records"*. That is a value in the core, which S-0 says it should not be —
   so (1) is the one we would adopt.

---

## SA-PY-82 — the cache tier for an unresolvable revoke is defeasible by a third party, and S-7 is missing the sentence S-9 has

**Status:** 🟢 **RULED 2026-10-09 (revision 10, A-32) — the defect is upheld and our remedy
is NOT the one taken. Built at `360e796`.** Arch withdrew the cache rather than promoting it:
*"a bounded store of records that may still matter cannot be made safe by promotion"* —
promotion closes the window only **after** the first use, and a flood between the revoke and
that use still evicts the record. ⚠ **And our own end-to-end row drove *revoke, use, flood*
and never *revoke, flood, use***, which is why the fix looked complete. An unresolvable
revoke is now `404 target_unresolved`; `MarkerCache`, the promotion and
`revoke-result.cached` are deleted here. **The most useful filing we have made, and the
remedy we proposed was wrong in a way our own test could not see.**

**Sections:** proposal `POST-0.8.3.25` rev 9, S-7 *Every revocation record lives as long as
what it cancels* (the cached arm) · S-7 *A revocation is never refused for want of a budget*
· S-9's third tier (*"bound if the key gains authority while cached"*) · §15.4.

### The asymmetry that is the tell

Revision 9 gives **both** bounded caches a tier-3 arm, and only one of them a promotion rule.

**S-9, for a key revocation:**

> *"**Otherwise** — a key this peer holds nothing from: the revocation is held in a bounded
> cache of declared size, consulted wherever the subtree is, **and bound if the key gains
> authority while cached**."*

**S-7, for a marker:**

> *"A revoke whose target this peer cannot resolve to a chain rooted here is held in a bounded
> cache of declared size, consulted wherever the marker subtree is, and answered `200` with
> `cached: true` … and the revoker's remedy is to present the chain."*

No promotion sentence. S-9 got one; S-7 did not.

### Why the missing sentence is a fail-open

The cache tier is keyed on **the revoker's** view of the target, and the holder's view is
different — a holder presents the whole chain, because that is how it gets authorized at all.
So **a token can be unresolvable at revoke time and fully resolvable at use time**, and the
record that cancels it then sits in an evictable LRU while the authority it cancels is live.

Now add the other rule revision 9 upholds, correctly: *"A revocation is **never refused** for
want of a budget."* Then any authenticated identity holding nothing but the floor can:

1. send `declared_size` revokes of hashes that resolve to nothing — each one well-formed, each
   one answered `200 cached: true`, none refused, because refusing is the fail-open direction;
2. evict the operator's genuine cached record;
3. and the holder then presents its chain, nothing names it, and **the revoked authority is
   honoured again.**

Arch named the cache tier as *"where revision 9 could be wrong"* (§15.4) and described the
exposure as *"an operator tool … gets `cached: true`, **which is honest**."* It is not merely
honest. It is **defeasible by a third party who holds nothing**, and the two rules that make
it so were landed in the same revision.

go's R9-6 is the same tier from the other side — go's check set had to start carrying the
token because a hash-only revoke got cached — and go judged the tier acceptable on that
evidence. We think the flood is the case that changes the judgement, and it is not reachable
from R9-6's instance.

### Why no local suite would find it

The vector needs three parties' views to disagree: a revoker that holds only a hash, a holder
that holds the chain, and a flooder that holds neither. Every one of our 5,448 local rows
constructs one party. We found it by **building §15.4's risk and then asking who else can
reach the cache** — which is the Audit Doctrine's A1 applied to a design rather than a value.

### What we did, and it is the proposed edit

`is_revoked` promotes a cached record to a bound marker **the moment the walk resolves the
link it names**. The chain resolving *is* the proof the record's lifetime is knowable, so the
record stops needing to be evictable; the `expires_at` is computed from that chain, so a
promoted record is indistinguishable from one bound at revoke time. It costs nothing: the walk
already has the chain, and the promotion runs only on a cache hit.

Driven end to end — revoke by bare hash → `cached: true`; use the token → refused **and**
promoted; then flood past the declared size → the record survives and the link stays refused
(`tests/integration/test_s7_durable_write_bound.py::test_a_cached_record_is_promoted_when_its_targets_chain_resolves`,
mutation-checked).

### What upstream could rule

1. **Give S-7 the sentence S-9 has**, with the better trigger: *"A cached record is bound when
   its target's chain is next resolved here, with the `expires_at` that chain gives it."* One
   sentence, no new mechanism, and it closes the flood completely — the attacker cannot keep a
   token both unresolvable and usable.
2. **And say the tiers are symmetric**, because the asymmetry is what hid this: both caches
   hold records whose lifetime is not *yet* knowable, and in both cases the thing that makes it
   knowable is an event the peer sees.
3. We would also accept **a per-revoker share of the cache**, but it is strictly worse: it
   bounds the flood's reach rather than removing the window, and it reintroduces exactly the
   per-party accounting revision 9 withdrew.

---

## SA-PY-81 — R-1 makes AUTHZ-GRANTEE-1's 401 collide with S-7's 403, and only one of the two is normative

**Status:** 🟢 **RULED AND BUILT — 2026-10-09, revision 8 R-i, in our favour.** *"The leaf
grantee is matched by hash **before** it is resolved. Mismatch → `403 capability_denied`; `401
unresolvable_grantee` only for an absent, zero or malformed grantee, or the author's own that
does not resolve."* `AUTHZ-GRANTEE-1` is **re-read against it**, not kept.

⭐ **Arch's reason is better than the symptom we filed.** We reported a code collision and
held the landed vector, which was right. Arch's reason to move is that **under request scoping
resolution-first made the status depend on what some other party happened to carry** — a
chain presented without the grantee's identity is ordinary now, so the same refusal answered
`401` or `403` according to an unrelated field. *"Resolving a grantee that is about to be
refused for not being the author is work with no verdict in it."*

**Built** in `protocol/auth.py`, and the vector is **split in two rather than flipped**,
because it had been asserting one code for two questions
(`tests/integration/test_authz_error_codes_v7_71.py`). One thing the ruling's wording made us
add that our own reading had missed: *absent, **zero** or not well-formed* is three cases, and
a **zero** hash is well-formed — right length, right format byte — so it reached the author
comparison and was refused as a mismatch. There is now an explicit well-formedness predicate
(`_is_well_formed_hash`) and a zero check in front of the match.

**Sections:** landed §5.2 / PR-3 (AUTHZ-GRANTEE-1, *"grantee RESOLUTION precedes
grantee/author matching"*) · proposal `POST-0.8.3.25` rev 5/6, S-7 *What a constituent may
revoke* (*"one whose target is below the root is **403 `capability_denied`**"*) · rev 7 R-1.

### The collision

PR-3's carve-out is landed and we hold a row for it: a leaf capability whose `grantee` does
not resolve to an identity entity is **`401 unresolvable_grantee`**, and that test runs
*before* the grantee/author comparison — deliberately, so an unresolvable grantee is not
collapsed into a generic 403.

S-7 names a different code for a request that is a member of that set: a multi-granter
constituent revoking a link **below** the group root *"is `403 capability_denied`"*. Under
arch's rev-6 ruling that request falls through to case (a), where the first thing it meets is
PR-3's resolution test — and the link below the root was granted to somebody else, so the
grantee resolves only if that party's identity happens to be in `included`.

### Why R-1 is what surfaced it

Before R-1, every identity any caller had ever carried was in the content store, so almost
every grantee resolved and the two rules agreed in practice. **With an inbound EXECUTE's
`included` request-scoped, a chain presented without some other party's identity is
ordinary** — and the answer flips from *"you are not the grantee"* to *"we cannot resolve
this"*, which is a different claim about whose fault it is. go measures it as a WARN:
*"refused, and the link below survives, but answered 401 `unresolvable_grantee`; S-7 names
403 `capability_denied`."*

### What we did

**Kept the landed order, and did not reorder on the strength of prose.** We tried the
reorder — resolve the grantee only when it claims to be the author — and it broke
`test_authz_error_codes_v7_71.py::test_unresolvable_grantee_is_401_not_403`, which holds
AUTHZ-GRANTEE-1 exactly. A reorder that makes a prose sentence green by making a landed
vector red is the shape that leaves a seat non-conformant on the row nobody re-ran, so the
behaviour stands and the collision is filed. The reasoning is at the call site in
`protocol/auth.py`.

### What upstream could rule

1. **Narrow PR-3.** The carve-out exists for a capability with **no real recipient** — a zero
   or malformed grantee, the bearer-cap surface SEC-18 surfaced. Say so: *"an absent, zero or
   malformed `grantee` is `401 unresolvable_grantee`; a well-formed `grantee` that is not the
   author is the 403 mismatch, and no resolution is attempted."* That makes both rules true,
   and it is also the better answer on its own terms — resolving a grantee we are about to
   reject for not being the author is work with no verdict attached.
2. **Or say S-7 means "refused", not "refused with this code"**, and let the 401 stand for
   this member. We would rather have (1): a code that says *"we cannot authenticate this"*
   for a request that authenticated perfectly is the kind of answer a caller debugs in the
   wrong place.

We would adopt (1) same-hour.

---

## SA-PY-80 — "a root this peer bound by an act of its operator" and rev 6 #4's definition of *bound* disagree, so an authorized tree writer can make anyone operator-chosen

**Status:** 🟢 **RULED 2026-10-08/09 and the escalation is GONE — not narrowed, deleted.**
Revision 8 ruled *"**no act**: the kind is replaced by what the root grants"* (R-d), weighing
both options we offered and taking neither verbatim. Revision 9 then **withdrew chosen-ness
entirely**, with the quota it existed to charge, so every bullet in *The escalation,
concretely* below is unreachable: there is no payer, no retention tier keyed on chosen-ness,
and the clock seam's rule (K-35) is now a lookup by key under the current configuration with
no provenance limb at all.

⭐ **This is the most useful outcome a filing of ours has had, and the credit is not ours.**
We proposed the two smallest edits that would close the hole. go asked the question that
actually closed it — *"is a quota the bound at all"* (F-6) — and the answer was no. Our
`chain_payer` is deleted; what is left is
`record_lifetime.chain_root_named_by_configuration`, read **only** by K-35's seam rule, with
a test that fails if a provenance limb comes back
(`tests/unit/test_rev9_lifetime_replaces_the_quota.py::test_the_seam_predicate_reads_configuration_and_not_provenance`).

**Sections:** proposal `POST-0.8.3.25` rev 7, S-7 *The durable-write bound* (*"a party the
operator chose"*, second kind) · rev 6 #4, S-9 (*"a stored capability link"*).

### The two sentences

Revision 7 names the second kind of operator-chosen grantee:

> *"an **operator-chosen grantee**: a key named by an exact-match
> `system/capability/policy/{peer}` entry whose `grants` are non-empty, or **the grantee of a
> root link this peer bound by an act of its operator**."*

Revision 6 #4 defines what *bound* means, for S-9's retention tiers:

> *"**A stored capability link** is one this peer has bound in its own tree, **by its own act
> or an authorized caller's**: §5.1's `capability_path_for` … returns a path for it."*

Each is sensible in its own place. Together they are a contradiction: revision 7 asks for *an
act of its **operator***, and the only definition of *bound* the proposal gives explicitly
admits **an authorized caller's** act.

### The escalation, concretely

A caller holding `tree:put` on `system/capability/grants/` — a narrower grant than operator
authority, and a perfectly ordinary one to delegate to a provisioning service — binds a root
link of its own choosing there. Under rev 6 #4's definition that link is now *bound*, so under
rev 7 its grantee is **operator-chosen**, and that grantee can:

* bind signatures over targets of its choosing, permanently, charged to its own fresh quota
  (R-1's second arm);
* have its case-(b) revokes written as permanent markers rather than cached (R-2);
* have a peer revocation naming it bound in the grow-only subtree rather than cached (S-9
  tier 2);
* **reach the declared seams** (R-3), including `system/validate/clock`, which moves this
  peer's `F` — the one operation the proposal calls *"a remote clock attack"*.

So a delegated write on one subtree composes into every durable store revision 7 was written
to bound, plus the clock. **The bound holds against a fresh identity and leaks against a
delegated writer**, which is the opposite of the ordering any of the other three kinds have.

### Why no probe would find it

`chain_payer` and S-9's retention are read-only predicates, and the escalation needs a grant
nobody's check set issues: every cohort harness is either the floor or the operator. It is
reachable only by reading the two definitions side by side, which is why it is filed rather
than measured.

### What we did

Implemented revision 7 as written, with rev 6 #4's definition behind it
(`durable_write.root_bound_by_operator` → `capability_path_for`), and recorded the gap here.
We did **not** narrow it locally: `capability_path_for` is the only *"bound"* predicate the
proposal gives, and inventing a second one — *"bound, and by us"* — would be inventing the
rule rather than implementing it. The practical exposure at this seat is small because the
floor does not reach `system/capability/grants/`.

### What upstream could rule

1. **Say which act.** Either revision 7 means rev 6 #4's definition — in which case delete
   *"by an act of its operator"*, and state that a write capability on the grants directory
   confers the power to make a grantee chosen — or it means something narrower, and the
   narrower thing needs a name. The obvious one: *a root whose binding was made under a
   capability rooted at an exact-match policy entry* — which is the first kind, applied
   recursively, and collapses the second kind into it.
2. **Or drop the second kind.** The first kind (an exact-match policy entry with non-empty
   grants) is already the operator's unambiguous statement, and it is what every harness
   actually uses. The second kind exists for a deployment that grants by binding rather than
   by policy; if that is real, (1) is needed anyway.

We would adopt (2) same-hour and (1)'s collapse same-day.

---

## SA-PY-79 — §6.5's "both routes produce identical post-state" cannot survive R-1, because a handler's authorized effect is now part of the post-state

**Status:** 🟢 **RULED 2026-10-09 (revision 9), and the sentence survives because the thing
that contradicted it was withdrawn.** Our sentence on post-state was taken at revision 8
(R-c) — *"the operation's own effect, not ingestion, and not charged"* — and revision 9 then
removed durable ingestion altogether: *"The landed sentence 'Both routes produce identical
post-state' holds: **carriage writes nothing by either route**."*

⭐ **The filing was right and the fix was not ours to propose.** We asked for the sentence to
be qualified; arch made it true instead, by deleting the write that made the two routes
differ. Worth remembering as the shape: *"this sentence is now false"* is a complete filing,
and the useful answer may be to change the mechanism rather than the sentence.

**Sections:** proposal `POST-0.8.3.25` rev 7, S-10's edit to §6.5 (*Envelope.included
signature ingestion*) · landed §6.5 (*"Both routes produce identical post-state"*) ·
`EXTENSION-CONTINUATION` CA-12.

### The sentence, and what revision 7 says about it

> *"The landed sentence **"Both routes produce identical post-state"** holds for the solicited
> surfaces; for an inbound EXECUTE the post-state is **a function of the envelope and the
> chain's root**, which every peer computes the same way."*

That is the claim this entry disputes. Revision 7's own §4-level guidance — and go's build
note, and ours — is that a **continuation install must persist the chain's signatures and the
`system/peer` entities they name, as its own authorized effect**, because CA-12 persists only
the links and a deferred authority verifies its chain long after the install request is gone.

So for one and the same envelope:

* dispatched at `system/continuation:install`, the post-state contains the chain's signatures;
* dispatched at `system/tree:get`, it contains none of them.

The post-state is therefore a function of the envelope, the chain's root, **and which
operation ran** — and across seats, **which handlers that seat implements**. A peer with no
continuation extension holds a different post-state for a byte-identical envelope than one
that has it, with both conformant.

### Why it matters beyond tidiness

The sentence is load-bearing for cohort comparison. Keystone's *"bind only what a handler
dereferences"* was declined precisely because *"it makes post-state a function of handler
internals"* — and the accepted fix makes it a function of handler internals anyway, one level
out: not of what a handler *reads*, but of what it *keeps*. If a check set ever compares
post-state across seats for an inbound EXECUTE (nothing does today), it has to know the
operation and the seat's extension set.

### What we did

Built it as revision 7 directs, including the install's persistence, and left the sentence
alone. `continuation._persist_chain_proof` carries the reasoning at the call site.

### What upstream could rule

1. **Narrow the sentence.** *"For an inbound EXECUTE, **ingestion's** post-state is a
   function of the envelope and the chain's root; what a handler persists as its own
   authorized effect is the operation's, and is not part of this rule."* One clause, and it
   makes the claim true.
2. **And say the install's obligation out loud.** Every seat will hit it — go's gate caught
   it the moment R-1 landed and ours would not have — so `EXTENSION-CONTINUATION` CA-12
   should name the signatures and the `system/peer` entities alongside the links, rather than
   leaving each seat to rediscover that a deferred authority needs them. go routed the same
   request (`-08-a` T-5).

We would adopt both as written.

---

## SA-PY-78 — S-7's pre-threshold withdrawal rests on a "group definition the local peer holds" that the core neither types nor locates, so the clause cannot be built

**Status:** ✅ **RULED and ADOPTED — 2026-10-08, proposal revision 6 §12 item #2. Built at
`36d3933`.**

> **The ruling.** *"A held group is the existing `system/capability/multi-granter` type, bound
> at `system/capability/multi-granters/{hex}`, `signers` sorted, found from a root by one
> hash. A pre-threshold withdrawal is charged to its constituent. **py's new type is not
> taken as proposed**: its `approval_window_ms` is consulted only by the signer, so it is
> local policy, and a field inside the hashed entity would make the group impossible to find
> from a root. **Dropping the condition is not taken**: it is the bound."*
>
> Our option (1) in the shape that works, and the correction is the useful part: we had put
> the approval window **inside** the hashed entity, which would have made the group
> unfindable from a root — the lookup is *"sort the root's `signers` the same way and hash
> `{signers, threshold}`"*, and any per-group field varies the hash.
>
> ⛔ **And the clause was unreachable for a reason none of the three of us had named**: the
> threshold count sits in the **chain predicate**, upstream of the withdrawal handler, so a
> faithful implementation of the four conditions still fails every pre-threshold row.
> `entity-core-rust` found and stated that (`ROUTING-2026-10-08-a` §1.1) and asked arch for
> the sentence; we had the same shape and had described the symptom without the mechanism.
> Revision 7 then made the condition apply to **every** withdrawal (R-4), not only a
> pre-threshold one.

**Sections:** proposal `POST-0.8.3.25` rev 5, S-7 *What a constituent may revoke*; S-11 (1);
§3.6 `system/capability/multi-granter`.

### The clause

> *"**A withdrawal does not wait for the root to reach `threshold`**: it is accepted when
> `audience` is the local peer, the author is in `signers`, the author's own signature on the
> root verifies, and `signers` and `threshold` equal **a group definition the local peer
> holds** (S-11 (1), which the `audience` must hold to sign)."*

The fourth condition is load-bearing and undefined. The core does not give the group
definition a type, a storage path, or a way to be written — S-11 (1) names it (*"never one
taken from the request"*) and §3.6 defines only the inline `multi-granter` struct, which **is**
taken from the request.

### Why it is not merely an unbuilt feature

The rationale for accepting a pre-threshold withdrawal is specific and good: *"a constituent
who signed during the approval window and then learns the coordinator is compromised must be
able to withdraw before the last signature arrives."* That is the exact window where a
withdrawal matters most, and it is the window neither seat can serve.

### What we did

Refused. Our case-(b) predicate runs the threshold count as its signature check, so a root
below `threshold` fails before the withdrawal arm is reached — a pre-threshold withdrawal is
`403`. `entity-core-go` reports the identical behaviour and the identical reason (`-07-d` §4
item 2: *"go holds none, so a withdrawal before `threshold` is refused `403`"*).

**Two ground-up seats converging on a refusal is not agreement that the clause is wrong** —
it is two implementers declining to invent a storage location for a security-relevant local
record. The convergence is the finding.

### What upstream could rule

1. **Type and locate it.** `system/capability/group-definition {signers, threshold,
   approval_window_ms}` at `system/capability/groups/{hex(definition)}`, written by a caller
   holding a capability on that subtree, read by the co-sign and withdrawal paths. Smallest
   change that makes the clause buildable, and it also gives S-11 (3)'s *"approval window its
   local group definition declares"* a home — which is undefined for the same reason.
2. **Drop the fourth condition** and accept a pre-threshold withdrawal on the first three
   (audience is local, author in `signers`, author's own signature verifies). Safe: the
   author is proving it signed the thing it is withdrawing from, which is self-certifying in
   exactly the way case (b) is.
3. **Withdraw the clause** and accept that a withdrawal waits for `threshold`, recording the
   approval-window exposure as not provided.

We would adopt (1) same-day and (2) same-hour. (3) we would argue against: the window it
gives up is the one the feature exists for.

---

## SA-PY-77 — a quota charged to the chain's root grantee cannot be rebuilt after a restart, because no record says who was charged

**Status:** ✅ **RULED and ADOPTED — 2026-10-08, proposal revision 6 §12 item #5. Built at
`36d3933`.**

> **The ruling.** *"The count is durable private state. `charged_to` is added to the marker
> and the withdrawal, so their share is rebuilt from the subtree. **Not on
> `system/peer/revocation`**: that is the revoked key's own signed statement, and it cannot
> carry a field its signer did not sign."*
>
> Taken as proposed on two of the three types we named, and the exclusion is the half we had
> wrong: we had asked for the field on `system/peer/revocation` too, which cannot have it —
> a key's self-revocation carries only what the key signed. So **a peer revocation's charge
> stays per-process**, as does a signature binding's, and `entity-core-rust` filed that
> residue as `ARCH-A6`. The direction it errs in is the safe one: a lost count refuses
> **later**, never earlier.

**Sections:** proposal `POST-0.8.3.25` rev 5, S-7 *Case-(b) growth is charged to the chain's
root grantee*; S-9's retention tiers.

### The gap

S-7 charges every durable write a chain makes possible — a case-(b) marker, a withdrawal, a
peer revocation bound because a chain names its key — against **a declared quota of that root
link's grantee**. The quota is therefore per-identity and durable in effect, and nothing
durable records *which identity each write was charged to*.

The marker type gains `revoked_by` (the revoking caller), which is **not** the party charged:
case (b)'s whole point is that the revoker is a granter somewhere on the chain, while the
charge falls on the root link's grantee. So after a restart the count must be rebuilt by
re-resolving every marker's chain to its root — and for the S-9 case (*a revocation bound
because a presented chain names the key*) it cannot be rebuilt at all, because the revocation
record names a key and no chain.

And the count cannot simply live in the tree: the subtree it would live in is **grow-only**
(S-7's reservation), so a counter there could never be decremented.

### What we did

Counted per process, not rebuilt across a restart, and said so at the call site.
`entity-core-go` reports the same (`-07-d` §4 item 5).

### What upstream could rule — a one-field fix

**Add `charged_to: system/hash` (the root grantee's `system/peer`) to every record a quota
charges**: `system/capability/revocation`, `system/capability/withdrawal`, and a
`system/peer/revocation` bound under S-9's expiring tier. Then the count is a scan of the
grow-only set itself, needs no second store, survives a restart, and the record says who paid
for it — which is also the only way an operator can see whose budget is being spent.

It costs one optional field on three types and removes a whole class of *"rebuilt by
resolving each chain"* reconstruction logic from every seat.

---

## SA-PY-76 — §4.7's discovery-dial MUST is vacuous under the reading one seat built, and both readings are available

**Status:** ✅ **RULED and ADOPTED — 2026-10-08, proposal revision 6 §12 item #6. Built at
`c8c1e66`.**

> **The ruling: reading B.** *"**Sequential.** The decision is made on the received `peer_id`,
> by a callback or predicate the caller supplies. Accepting every identity is permitted, and
> its cost is stated. **The MUST stays, and is no longer vacuous**: an implementation that
> decides before the hello now breaks it, and K-17 drives both branches."*
>
> ⭐ **The vacuity argument is what carried it.** We did not argue that reading B was nicer;
> we argued that under reading A *"MUST NOT send `authenticate` until the caller has accepted
> that identity"* **constrains nothing**, because acceptance preceded the identity — and that
> a MUST no input can break is not a requirement. Arch kept the MUST and made it breakable,
> which is the outcome that argument asks for rather than the one we preferred.
>
> **Built from nothing**: this seat had no discovery dial at all, so there was no state the
> MUST governed. `Connection.connect` now takes `accept_identity`, evaluates it after the
> hello's own checks and before `authenticate`, and a refusal ends the session with no frame.
> Driven through `system/validate/discovery-dial`, both branches.

**Sections:** proposal `POST-0.8.3.25` rev 5, S-2 *Dialing names the peer* (edit to §4.7).

### The text, and the two readings

> *"A dial by address alone is a **discovery dial**: it authenticates *a* key, not a peer the
> caller chose. An implementation MUST NOT make one implicitly — a caller requests it
> explicitly, receives the responder's `peer_id`, and decides by its own policy whether to
> trust it (trust on first use, as SSH's `known_hosts`). An initiator MUST NOT send
> `authenticate`, or anything else, on a discovery-dialed session until the caller has
> accepted that identity."*

* **Reading A (go's, `-07-d` §4 item 6).** The caller opts into discovery **up front**
  (`AllowDiscovery`), and the initiator then sends `authenticate` as soon as it has verified
  the responder. The explicit request is the acceptance.
* **Reading B.** *"Receives the responder's `peer_id`, and decides"* is sequential: the
  decision follows the hello, so a TOFU caller needs a callback and the session waits on it.

### Why it matters, and why it is more than a style choice

**Under reading A the final MUST is vacuous.** *"MUST NOT send `authenticate` until the caller
has accepted that identity"* constrains nothing if acceptance was given before the identity
was known — there is no state in which the sentence can be violated. A MUST that no input can
break is not a requirement, and its presence in the text is evidence the drafter meant
reading B.

The two are also different security postures, and the difference is exactly SSH's: reading A
is `StrictHostKeyChecking=no`, reading B is the fingerprint prompt. Both are defensible
deployments; only one is what *"decides by its own policy whether to trust it"* describes.

### What we did

Neither, yet — this peer's dial names its peer and we expose no discovery dial, so we are not
in the state the MUST governs. Filing before building rather than after, because the choice
is observable (`K-17`: *"a discovery dial sends nothing after the exchange before the caller
accepts the identity"* is driven by **the absence of a frame within a declared bound**, so the
two readings produce different wire traces).

### What upstream could rule

Say which, in one sentence. If A: delete the final MUST, since it cannot be violated, and say
that the explicit request IS the acceptance. If B: say the acceptance is a decision made
**after** the `peer_id` is received, and note that an implementation needs a callback for it.

---

## SA-PY-75 — S-13 keys fail-closed on "the container", and `constraints` holds nested containers the rule does not reach

**Status:** ✅ **RULED and ADOPTED — 2026-10-08, proposal revision 6 §12 item #12. Built at
`c8c1e66`.**

> **The ruling.** *"A constraint value is fail-closed all the way down. A handler that
> declares a key whose value is structured declares that it understands every field of that
> value. A field inside it that the handler does not understand makes the entry unreadable
> for that handler, exactly as an undeclared key does."* Plus the two things we had not asked
> for and needed: *"the declaration ships with the handler's code"* — compiled from the peer,
> installed from its stored `system/handler`, **never from the request** — and the named
> extension keys (`EXTENSION-QUERY`'s `max_results` and `type_scope`, `EXTENSION-COMPUTE`'s
> `system/compute`).
>
> ⚠ **Arch also stated the inverted default, which we had not thought about:** before S-13 an
> unknown constraint key was ignored and the grant worked; after it, the same grant is
> unusable at a handler that has not declared the key — so *"every handler that reads
> `constraints` owes a declaration, and a missing one shows up as `403 capability_denied` on
> a capability that looks right."*

**Sections:** proposal `POST-0.8.3.25` rev 5, S-13 (*the rule is keyed on the container*);
§5.6 *Constraints*; `EXTENSION-COMPUTE` §7.2.

### The gap

S-13 (rev 4, L-17) keys fail-closed on the **container**, never on the field: *"`delegation_caveats`
and `constraints` are restriction-bearing containers. Every key inside them is a
restriction."* The dispatcher compares a grant entry's `constraints` keys against the target
handler's declared `constraint_keys` and skips the entry on any undeclared one.

But a real constraint key's **value is itself a map of keys**. `EXTENSION-COMPUTE` reads
`constraints["system/compute"]["max_compute_operations"]` and `["max_compute_depth"]`. The
declaration is the outer key — `system/compute` — because that is what a grant entry carries
and what the set-difference compares. **An unknown key inside that inner map is not reached by
the rule, and it fails open exactly as an unknown outer key did before S-13.**

A delegator narrowing a compute budget with a key this verifier does not implement —
`max_compute_memory`, say — gets a link wider than it wrote, which is the defect S-13 exists
to close, one level down.

### What we did

Declared the outer keys (`system/compute` for compute; `type_scope`/`max_results` for query;
`source_peer_id`/`substitute_types` for substitute-http) and named the residual at the
declaration site. We did **not** invent a recursive rule: *"keyed on the container"* names two
containers and an inner map is a third the text does not mention, so a recursive reading is
ours to propose rather than to assume.

### What upstream could rule

1. **Make the rule recursive** on `constraints`: every map-valued constraint key is itself a
   restriction-bearing container, and a handler declares the full key paths it enforces
   (`system/compute.max_compute_operations`). Closes the hole; costs every handler a longer
   declaration.
2. **Forbid nesting** in `constraints` — a constraint key's value is a scalar or an array,
   never a map — and have COMPUTE flatten to `compute_max_operations` /
   `compute_max_depth`. Closes it structurally, and makes the set-difference total. Breaks
   COMPUTE's current wire shape.
3. **Rule it out of scope**: an inner map is the handler's own business, and a handler that
   reads a nested budget declares the outer key and is responsible for failing closed on its
   own unknown inner keys. Cheapest, and it puts a fail-closed obligation in a place no
   cross-impl check can see.

We prefer (2) — a total predicate beats a recursive one — and would adopt (1) without
argument. (3) we would flag: *"the handler is responsible"* is where the first S-13 defect
lived.

---

## SA-PY-74 — §3.6's multi-granter `audience` is a peer-id and `signers` are hashes, so "a member of `signers`" needs a key lookup that `0.8.3.21` deleted the machinery for

**Status:** ✅ **RULED and ADOPTED — 2026-10-08, proposal revision 6 §12 item #13. Built at
`36d3933`.**

> **The ruling.** *"**`system/hash`.** Its membership check is against `signers`, which are
> hashes, and a listed signer that has not signed supplies no key from which to derive a
> `peer_id`. EXECUTE's `audience` stays `system/peer-id`: it is compared with `local_peer_id`
> at the address gate."*
>
> Taken exactly as proposed, and the consequence is bigger than the type: **the membership
> test moved to the M3 shape gate**, which is the whole value of it. Under the peer-id typing
> it needed a lookup the shape gate does not have, so M3 could not answer the whole of
> itself; as a byte compare `validate` can run it too. `entity-core-rust` reports the same
> (*"your M6-only check becomes a byte compare that `validate` can do too"*).
>
> ⛔ **One thing the ruling creates, and all three seats worked around it the same way:** rev
> 4 made `audience` **required** on this type, and a *held group* is this type with
> `audience` absent — so the published declaration and the group's shape contradict each
> other. All three of us declare it required (keeping the census row green) and validate a
> group by a separate predicate that requires `audience` absent. `entity-core-rust` filed it
> as `ARCH-A1` and we confirmed it; the ruling is still owed.

**Sections:** proposal `POST-0.8.3.25` rev 4/5, S-7 *A multi-granter root*; §3.6
`system/capability/multi-granter`; §5.5 M6; landed `0.8.3.21` (`canonicalize_peer_id`
withdrawn).

### The mismatch

Revision 4 adds `audience: {type_ref: "system/peer-id"}` to the multi-granter struct and
requires that **it MUST be a member of `signers`**. `signers` is
`{array_of: {type_ref: "system/hash"}}` — the constituents' `system/peer` **content hashes**.

A peer-id and a content hash are different values over different bytes. So *"a member of
`signers`"* is a **cross-representation** comparison: the verifier must resolve every signer's
`system/peer` entity and derive its peer-id before it can answer. A signer whose identity
entity this peer cannot resolve makes the membership question unanswerable, so the check fails
closed — on a condition about the *structure* of the token, decided by what happens to be in a
store.

### Why this is a named pattern and not a nit

`0.8.3.21` deleted `canonicalize_peer_id`, the `peer_canon` module and its
`pending-canonicalization` state for exactly this reason: *"a hash-form spelling cannot be
turned back into the key, so **every comparison against it needed a key lookup** — and the
lookups were the source of the `peers` defects ruled at `0.8.2.29` and `0.8.3.20`."* The
replacement rule is one form per `key_type` and **comparison is byte equality**, with *"no
comparison needs a public key."*

This field reintroduces the lookup, in a security check, one revision later.

### What we did

Implemented it: the root check pins `audience == local_peer_id` (peer-id to peer-id, byte
equality, no lookup) and answers membership in the **same loop** that already resolves each
signer's identity for M6's *"and has signed"* — so the cost is shared and a signer that does
not resolve cannot be the audience as far as this peer can tell. Fail-closed, and the
reasoning is at the call site.

### What upstream could rule — a one-line fix

**Make `audience` a `system/hash`** — the chosen constituent's `system/peer` content hash,
the same representation `signers` already uses. Then:

* *"a member of `signers`"* is byte equality over the array, with no lookup at all;
* *"valid only where `local_peer_id = audience`"* is a comparison against
  `content_hash(system/peer)` of the local key, which **every peer can compute from its own
  keypair** without resolving anything.

Both halves get cheaper and the `0.8.3.21` discipline is preserved. The only thing lost is
human readability of the field, and a `system/hash` beside a `signers` array of
`system/hash` is arguably more readable than one value in a different representation from its
own membership set.

---

## SA-PY-73 — §7.4's peer-id varints: minimality is unruled, and one seat refuses a value at decode that §7.4's decode does not reject

**Status:** 🟡 **Open — filed 2026-10-06, while fixing the defect behind go's `C-15`.** No
input can currently tell the two readings apart on the wire, which is why this is a filing
rather than a divergence.

**Sections:** `ENTITY-CORE-PROTOCOL` §7.4 (`derive_peer_id` / `decode_peer_id`), §1.5 (the
`key_type` and `hash_type` registries), v7.67 §5 (the integer value 255 is reserved)

**The ask, in two sentences:** §7.4's `decode_peer_id` returns *does-not-decode* when *"either
varint is malformed"* and does not say whether a **non-minimal** encoding (`0x80 0x00` for `0`)
is malformed; and it says in terms that decode *"does NOT check the form: `is_canonical_peer_id`
does that"*, while `entity-core-go`'s `readVarintU8` refuses the integer value `0xFF` at decode
on v7.67 §5's reserved-code rule, which is a form fact. Both are one-line answers; neither
changes any outcome today.

### What we did, and why

**Non-minimal: accept.** go accepts it (`readVarintU8` takes `b[1] <= 0x01` with no minimality
test), §7.4 does not name minimality among its malformed cases, and a stricter decoder here
would refuse a string a sibling peer admits — which is a cohort partition created by a reading,
not by a rule. Pinned as a row with its reasoning in
`tests/unit/test_peer_id_varint_7_4.py::test_a_non_minimal_varint_is_accepted_and_that_matches_go`.

**`0xFF` at decode: do not refuse.** We let it decode and fail the form predicate, because §7.4
is explicit that decode is form-agnostic. The outcomes coincide: `0xFF` is in neither
`ALLOCATED_KEY_TYPES` nor the canonical-form table, so `is_canonical_peer_id` is false either
way and the §5.4 path guard leaves the segment addressable under §1.4 either way. **Recorded
because it is a divergence that currently has no observable, not because it bites.**

### Why it is worth a sentence upstream anyway

The §7.4 varint is the one place in this protocol where a code's **encoding** is variable-width,
and this round proved the surface is not theoretical: both py's encoder and its decoder spelled
the prefix fixed-width, every code below `0x80` agreed, and the single allocated code above it
(`0xFE`) produced a **cross-peer authority split on one signed grant** — go's `C-15`, red here
only. A registry that one day allocates a second code above `0x7F` will re-run this, and the two
unruled questions above are exactly what a second implementer has to guess.

---

## SA-PY-72 — `EXTENSION-REVISION` and `EXTENSION-TREE` raise 409s and 503s their own code tables do not define

**Status:** 🟡 **Open — filed 2026-10-06, adopting X-10's defaults in the meantime.**
`entity-core-go` reached the `branch_exists` half independently and has already asked arch
(`ROUTING-2026-10-05-e` §0 line 6); this entry is py's input to that ask plus the three sites it
does not name.

**Sections:** `ENTITY-CORE-PROTOCOL` §3.3 (the Default-code force, `0.8.2.7`/`0.8.2.9`, and
X-10's four defaults) · `EXTENSION-REVISION` §4.4 (which defines `tag_exists`,
`stale_expected_hash` and `config/concurrent-modification` and no branch or push code) ·
`EXTENSION-TREE` (which defines no 503 row at all)

**The ask, in one sentence:** four handler conditions have a real, distinct, caller-actionable
cause and **no defined code to carry it**, so under §3.3 they all collapse into the status
default and the caller loses the distinction — `409 branch_exists`, `409` push-behind,
`409` push-diverged, and tree's `503` cascade-depth bound.

`EXTENSION-DISCOVERY` §3.1 is the worked example of the alternative: it owns
`discovery_scan_overflow` outright, with the status mapping stated, and that code is kept here
unchanged. The three surfaces above want the same treatment or an explicit ruling that the
default is enough.

### What we did in the meantime

Every one takes X-10's default (`conflict` / `service_unavailable`) with the cause preserved in
the `message`. Held by `tests/unit/test_status_code_hygiene_x10.py`, whose allowlist carries
each code's spec home — so if a REVISION-owned spelling is ruled, the entry that adopts it has
to name the table it came from.

### ⭐ And a method finding for the cohort, which is the part worth routing

go censused all three ground-up trees by **searching each spelling as a whole word across both
spec repos** and keeping the ones that hit. That method has a false-negative mode and it fired
here: **`diverged` hits.** `EXTENSION-REVISION` uses the word repeatedly — as a *relationship
value in a push result* — and never as a 409 `code`. A spelling that exists in the prose as
something else passes the search and is still undefined as a code, and the same method would
bless any error code named after a domain noun (`behind`, `conflict`, `pending`, …). **What
survives a text search is a candidate; what settles it is finding the code in a code table.**
go's census missed `diverged`, `discovery_scan_failed` and `discovery_announce_failed` at this
seat for that reason, and the first two of those are the ones a reader would most expect to be
defined, because each sits beside a genuinely defined sibling.

---

## SA-PY-71 — the mis-keyed-RESOLVED-`included` check cannot select a resolved entry, so it is a coin against mechanism (b)

**Status:** 🟡 **Open — filed 2026-10-05. A harness finding against
`entity-core-go`'s `preadmission_refusal.preadmission_miskeyed_included_refused`, plus the
one-sentence §1.8 note arch still owes.** Measured, not argued: **2 FAIL / 3 PASS in five
consecutive runs against an unchanged py peer** (`validate-peer -category
preadmission_refusal`).

**Sections:** `ENTITY-CORE-PROTOCOL` §1.8 item 1 (the two conformant `included` mechanisms),
§5.2a (no uniform verdict required for an unreferenced mis-keyed entry), §5.8 (the chain rides
in `included`)

**The ask, in one sentence:** the check selects its forgery target as the **minimum hash bytes**
over the *prober's own* `included` map, and go's client appends **everything** from the
authenticate response — a superset of what a mechanism-(b) peer resolves — so the selected entry
is sometimes one the target never looks up, which is precisely the **unreferenced** case §5.2a
exempts; the check's own comment says it targets a resolved entry *"on purpose"*, and min-hash
selection cannot deliver that.

### ⛔ Why this is a cohort-record problem and not a nit

go measured this seat on 10-03 and reported `FAIL (status=200)`. It measured the same seat on
10-05 and reported *"your §1.8 mis-keyed-`included` 200 from 10-03 is now a PASS. **Whatever you
landed closed it.**"* **Nothing was landed for it.** Two draws of one die, entered into the
cohort record as a before and an after — and the second draw closed a row nobody then
re-examined.

### What py actually does, driven against EVERY entry

`tests/integration/test_miskeyed_resolved_included_census_1_8.py` replaces the die roll with a
census. Substituting a well-formed `test/x` for each entry of py's own authenticated envelope:

| # | type | status | reason |
|---|---|---|---|
| 0 | `system/peer` | 401 | Identity entity not found in included |
| 1 | `system/signature` | 401 | Signature for execute not found in included |
| 2 | `system/capability/token` | 403 | Capability entity not found in included |
| 3 | `system/signature` | 403 | chain invalid: Signature for capability (depth 0) |
| 4 | `system/peer` | 403 | chain invalid: Granter identity (depth 0) |

**Every resolved entry refuses.** The first hypothesis — that the genuine entry is recovered
from the content store, so some entries admit — is **refuted** by that table; there is no store
fallback on this path. So the `200` cannot come from an entry py resolves.

The remaining explanation is the prober's envelope, and it reproduces: appending one genuinely
unreferenced entry and substituting *it* yields `200`, which is conformant.

### The mechanism, stated as a general hazard

An `included` entry's "resolvedness" is a property of the **target's** verification graph, not
of the prober's envelope. A prober that selects by hash is selecting blind to the only fact that
matters. This is the standing *"a probe family's blind spot is the seat the prober sits in"* law
in a new shape — the blind spot here is the prober's **own** `included` set, which it controls
and does not inspect.

### What we want

1. **To go, a harness fix:** select the target by **logical role** — the granter identity or the
   capability signature, which the chain walk provably resolves — or drive **every** entry and
   require that at least one refuses. Either makes the check deterministic against both
   mechanisms.
2. **To arch, the owed sentence:** §1.8's note for the unreferenced case (go's
   `ROUTING-2026-09-16-a` records it as still owed) should say explicitly that *resolvedness is
   assessed at the receiving peer*, so a check set cannot assert it from the sender's side.

**Not claimed:** that py is insecure here. Under (b) authority resolves by validated
`content_hash` and never by position, so a substituted entity is only ever *unreachable* — and
that is measured too: a substituted capability granting `/*/*` on every dimension does not
authorize a foreign-namespace write.

---

## SA-PY-70 — §6.2 sizes the policy `peer_pattern` hex to the ACTIVE format; §4.5a item 1a pins it to the FLOOR

**Status:** 🟡 **Open — filed 2026-10-05. `entity-core-go` reached the same reading
independently and routed it to `entity-system-architecture` tagged *unsure* (its
`ROUTING-2026-10-05-a` §3 item 8, `U-2`, *"tell us if yours differs"*). We concur with go, and
this entry is py's input to that ask.** On a SHA-256 home the two readings agree on every
input, so nothing in the cohort can currently measure the divergence.

**Sections:** `ENTITY-CORE-PROTOCOL` §6.2 (`configure`'s three `peer_pattern` forms, 0.8.3.24)
vs §4.5a **item 1a** (the identity entity is floor-authored unconditionally, v7.77), §1.2
(peer home format) and §6.9a (`policy/{self_identity_hash_hex}`)

**The ask, in one sentence:** §6.2's refusal clause sizes the hex `peer_pattern` to *"the active
`content_hash_format`'s"* width, but a `peer_pattern` is an **identity** hash and §4.5a item 1a
authors identity entities *"under ECFv1-SHA-256 (`0x00`) **unconditionally** — on every
connection, whatever the active format, and whatever the peer's home format"* — so the width is
always **66 characters** and §6.2's clause is wrong on a non-floor home rather than merely
imprecise.

### Why the two cannot both be right

§6.2 (0.8.3.24): *"`configure` MUST refuse a `peer_pattern` that is none of the three forms
`400 invalid_request` — a partial prefix, a value carrying a `/`, the empty string, or **a hex
string of any length other than the active `content_hash_format`'s** (§4.5a keeps one per peer,
so an entry of another length could never match)."*

§4.5a item 1a: *"The identity entity a peer presents (§4.6's `peer_entity`) is authored under
**ECFv1-SHA-256 (`0x00`) unconditionally** … This is the single exception to §1.2's 'a peer's
persistent state is uniformly its home format'."* §1.2 names the same exception; §577 adds
*"the authored form and the floor-derived form are **the same bytes on every connection**"*.

And §6.9a stores the entry at `system/capability/policy/{self_identity_hash_hex}` — the hex of
that identity hash. So on a SHA-384 home:

- **item 1a's reading:** the identity hash is 33 bytes of floor hash → the pattern is 66 hex.
- **§6.2's reading:** the active format is SHA-384 → the pattern is 98 hex.

Item 1a is a named exception stated three times in normative text and §6.2's clause is a
parenthetical justification attached to a refusal list, so item 1a governs — but the clause as
written is a `[MUST]` about which inputs to refuse, and a peer that follows it on a SHA-384 home
refuses the only pattern that can ever match.

### ⛔ py's previous behaviour was wrong under BOTH readings

`_valid_peer_pattern` accepted **any** lowercase hex that decoded to a structurally valid
`content_hash` — any supported format byte with a matching digest width. So on a SHA-256 home it
accepted 98-hex SHA-384 patterns, where §6.2 wants only the active width (66) and item 1a wants
only the floor's (66). The old rationale is recorded in the retired test and was the premise
item 1a deletes: *"a SHA-384 home peer's canonical peer hash is 98 hex, so a hardcoded 66 would
reject it."* That peer's identity entity is at the floor too.

### What we did

`classify_peer_pattern` accepts exactly 66 characters of valid floor-format content hash, and
refuses every other hex width `400 invalid_request` per §6.2's own clause with the length fixed
by item 1a. Held in `tests/integration/test_v764_policy_dual_form.py::
test_the_hex_peer_pattern_width_is_the_FLOORS_not_the_active_formats`, which states the
contradiction in the docstring so the next session does not re-derive it.

**What we want ruled:** either §6.2's width clause is corrected to name the floor (and cite item
1a), or item 1a is scoped so that the policy surface really does follow the active format — in
which case the `{peer_id_hex}` path segment and `signature.signer` need the same treatment and
item 1a's *"one value instead of two that coincide"* argument needs revisiting. The first is
almost certainly intended; the point of filing is that a `[MUST]` refusal list disagreeing with
a named exception is a cross-peer-observable divergence on a non-floor home, and nobody in the
cohort runs one by default.

---

## SA-PY-69 — §5.4's `.21` path arm, read literally, makes §1.4's universal address space unaddressable

**Status:** ✅ **CLOSED — ruled in py's shape at `0.8.3.24`, adopted at `9b7ca88`.** The fold
names the predicate we had implemented and goes one notch wider than our reading: the guard
fires where the `key_type` **has a declared form** in §1.5's canonical-form table
(`has_declared_form`), and *"a `key_type` with no declared form is left addressable, because the
universal address space addresses identities this peer cannot verify (§1.4)"* — the exact
sentence this entry asked for. The widening is that §1.5's table declares **eleven** codes
including the Reserved `0x03`–`0x0A`, where our narrow reading keyed on the three this peer can
sign with, so every non-canonical spelling under `0x03`–`0x0A` had stayed addressable.
`entity-core-go` found the identical gap in its own guard and routed it as item 5 of what
building `.24` taught it. `0.8.3.24` also adds the digest-**length** half (`in_declared_form`),
which neither seat had. Left in place rather than deleted because the entry records a reading
the pseudocode still admits if read without the new predicate.

*(Original filing below, unchanged.)*

**Status when filed:** 🟡 **Open — found by the cohort gate, 2026-10-02. py implements the
narrow reading; 8 of the 15 validator failures came from the wide one.**

**Sections:** `ENTITY-CORE-PROTOCOL` §5.4 `validate_absolute_path` (0.8.3.21 arm) vs §1.4
(universal address space) and §1.5 (one form per `key_type`)

**The ask, in one sentence:** §5.4's new arm reads *"a segment that decodes as a peer-id in a
form §1.5 does not admit names no peer"* and its pseudocode guard is `decode_peer_id(...)
decodes and not is_canonical_peer_id(...)` — but `decode_peer_id` is **deliberately
form-agnostic** and accepts any ≥2-byte Base58 string, so the literal guard refuses **every**
first path segment that is not a canonical peer-id of an **allocated** algorithm, which
includes every peer-id this peer has never met.

### The two inputs `is_canonical_peer_id` is false for, and only one is §5.4's

§5.2's `is_canonical_peer_id` returns false when:

1. the `key_type` is **allocated** and the `hash_type` is not that key_type's canonical one —
   §1.5's own stated example, *"the SHA-256 form of an Ed25519 key"*. This really is *"a peer-id
   in a form §1.5 does not admit"*: a known algorithm, spelled wrong.
2. the `key_type` is **unallocated** — in which case the value is not a peer-id in any form,
   admitted or otherwise, and there is no *"form §1.5 does not admit"* for it to be in.

§5.4's sentence is about (1). Its pseudocode cannot distinguish them, because
`is_canonical_peer_id` folds both into one bool and §7.4 says in terms that `decode_peer_id`
*"does NOT check the form"*.

### ⛔ Why this is not a reading nit — it cost 8 conformance failures and a code regression

§1.4's universal address space requires that `/{otherPeerID}/foo` be an **addressable slot**:
a peer can publish into another peer's namespace and list it. The whole point is that the
local peer **has no local fact** with which to decide whether a stranger's identifier is a real
key — and under the wide reading it refuses the slot on exactly that absence.

Measured on `validate-complete.sh python` @ `entity-core-go` `a8191ae`:

- `universal_address_space.foreign_namespace_publish_lands_at_absolute_path` → `400`,
  *"universal address space not addressable"*; three dependent checks blocked behind it
- `serving_mode.multi_peer_publish_via_tree_put` → `400`, *"peer cannot publish other peers'
  namespaces; universal-tree semantic broken"*; `peers_list_surfaces_other_peer` blocked
- ⚠ **a code regression** on `authz.dispatch_inbound_foreign_namespace_refused`, which requires
  `400 invalid_request` **at canonicalization** and got `400 invalid_path` — the new arm firing
  before the §1.4 routing gate and answering with the wrong remedy

**The check set addresses foreign namespaces with SYNTHETIC peer-ids** — e.g.
`1HtVqLgPqkScVxjVN8VFGFiH7T2P3aSDwJxQ8DGEoooo2z`, and `universal_address_space.
grants_sufficient` describes it as *"a synthetic foreign namespace"* in its own text. So under
the wide reading the corpus itself is non-conformant input, which is the signal that the reading
is wrong rather than the corpus.

### What we did

`validate_absolute_path` fires **only** on case (1): the segment decodes, its `key_type` is
allocated (`canonical_hash_type(key_type) is not None`), and its `hash_type` is not the
canonical one. An unallocated `key_type` is left to §5.4's own shape check.

Every security property `.21` is for survives: the SHA-256 form of an Ed25519 key is still
refused in a path exactly as in a `peer_id` field, and so is the `0xFE` identity form. Both are
pinned, because a narrowing that lost them would have traded a conformance failure for the
defect `.21` was written to close.

### What upstream could rule

1. **Amend §5.4's guard to name the allocated-`key_type` condition** — smallest change, matches
   §1.5's own example, and keeps §1.4 addressable. Our reading, and we would adopt the wording
   same-day.
2. **Keep the wide reading and re-mint the corpus's foreign-namespace fixtures** to real
   canonical peer-ids. ⚠ We argue against: it makes *"can this peer address a namespace"*
   depend on whether the identifier happens to decode to an allocated algorithm, which is a
   property of the **stranger's key**, not of the path — and a peer-id from a `key_type` a
   given peer has not implemented would then be unaddressable at that peer and addressable at
   its neighbour. That is a cross-peer divergence on the address space itself.
3. **Say explicitly that §5.4's arm does not reach a first segment naming a peer this peer has
   never met.** Equivalent to (1) in effect; worse as text, because it invites the reading that
   *"never met"* is a local-state question, which it must not be.

### Cross-impl question worth asking with it

**go's gate is green at `.23`, so go does not refuse the synthetic fixture.** Either go has not
implemented §5.4's `.21` arm at all, or go reached the narrow reading independently, or go's
`decode_peer_id` rejects an unallocated `key_type` (which would contradict §7.4's *"does NOT
check the form"*). Worth asking which — if go simply has not built the arm, then **no seat has
measured the wide reading** and this entry is the only evidence it is unimplementable. Worth
asking rust before the ruling for the same reason.

---

## SA-PY-68 — `EXTENSION-NETWORK` §5.0 gates on a signal `ENTITY-CORE-PROTOCOL` §4.1 explicitly defers

**Status:** 🟡 **Open — found while building `EXTENSION-NETWORK` 1.15 ① (2026-10-02). py
implements the one qualifying signal that exists and refuses to pretend about the other.**

**Sections:** `EXTENSION-NETWORK` §5.0 / §12.1 (1.15 ①, the accepting end's keepalive gate)
vs `ENTITY-CORE-PROTOCOL` §4.1 (leg-3 reachability gating)

**The ask, in one sentence:** §5.0 permits the accepting end to probe an initiator once it
*"has shown it serves inbound requests on that connection — by core's inbound-dispatch
signal, or by sending a `connect:ping` of its own"* — but core §4.1 says the inbound-dispatch
signalling mechanism is **deferred and unspecified**, so a peer has nothing to read and the
disjunction has one implementable arm.

### The two sentences

`EXTENSION-NETWORK` §5.0 (1.15 ①), normative, `[MUST]`:

> The accepting end of a connection therefore runs its loop toward the initiator only once the
> initiator has shown it serves inbound requests on that connection — **by core's
> inbound-dispatch signal**, or by sending a `connect:ping` of its own.

`ENTITY-CORE-PROTOCOL` §4.1:

> The signalling mechanism by which a serving initiator opts into leg 3 (a `hello`
> "accepts-inbound" capability, or initiator-requested reverse capability) is **deferred** — no
> reference impl currently sends leg 3 (the diagram is aspirational on that leg). When a
> serving-initiator use case surfaces, the mechanism is pinned then.

So §5.0 cites, as one of two ways to satisfy a MUST, a signal core declines to define.

### Why this is not a wording nit — it produces a VACUOUS gate, which reads as compliance

An implementer who takes the first arm seriously goes looking for something in their tree that
means *"this counterpart accepts inbound dispatch."* There is no such thing, so what they find
is **the nearest local proxy**, and a proxy is not a signal. We did exactly this and measured
the result:

- py's first draft gated on its §6.11(b) **reentry binding**, reasoning that a client-style
  initiator never establishes one. That is the reasoning `entity-core-go` gives for its own
  gate (their `ROUTING-2026-10-02-d` §2; routed to arch for confirmation as their `-c` §3.1,
  where arch's own note is that it *"captures the intent but isn't literally wait for the
  initiator's first ping"*).
- ⛔ **At this seat the reentry binding is registered for EVERY accepted established
  connection** (`_register_inbound_reentry`, called unconditionally at establishment, because
  §6.11(b) needs the origination seam findable by peer-id for *any* peer). So the predicate was
  **always true**, the gate never closed, and the acceptor went on sending unsolicited pings to
  idle client-style initiators — the precise input 1.15 ① forbids.
- It was caught by an end-to-end test against a socket, **not** by review and not by a unit
  test on the predicate: a vacuous gate passes every test written about the thing it gates.

**The damage this MUST prevents is not a failed ping.** Core §4.1: *"An unsolicited inbound
`authenticate` corrupts a client-style initiator's next read."* The same is true of a ping. So
the cost of each seat quietly picking its own proxy is a corrupted read at the counterpart,
attributed to whatever that counterpart was doing at the time.

### What we did

py gates on the **inbound `connect:ping` alone** (`Peer._initiator_serves_inbound`, flag set by
the established-ping branch). Sound on §5.0's own reasoning — *"every end that implements this
extension serves pings"*, so an end that has pinged has demonstrated it reads inbound requests
— and it accepts the cost §5.0 itself states: *"A core-only client that never pings is never
probed, and a silent one is detected only when the transport fails."*

Between two peers nothing is lost: the dialer's loop runs from establishment, so its first ping
arrives within one idle interval and unlocks the acceptor.

Driven by `tests/integration/test_keepalive_network_1_14_and_1_15.py` —
`test_an_idle_client_is_never_sent_an_unsolicited_ping` (a `Connection` with its demuxer reader
stopped, which is the only faithful model of a client-style initiator at this seat) and
`test_a_client_that_pings_IS_then_probed`, so the gate is proved to be a gate rather than an
off switch.

### What upstream could rule

1. **Strike the first arm until core pins the mechanism** — smallest change, and it makes the
   MUST implementable as written. §5.0 would read *"…only once the initiator has sent a
   `connect:ping`"*, with a forward note that core's signal joins the disjunction when §4.1
   lands it.
2. **Pin the mechanism in core §4.1 now** — a `hello` `accepts_inbound` boolean is the obvious
   shape and §4.1 already names it as a candidate. Then both arms are real. This is the better
   end state and the larger change; note it also settles leg 3, which is why §4.1 deferred it.
3. **Name an explicit local-proxy allowance** — e.g. *"or by any locally-observable fact that
   the counterpart has served an inbound request on this connection."* ⚠ We would argue
   against: it is what the cohort is doing already, unstated, and it is how two conformant
   peers reach different answers about the same counterpart with no observable disagreement.

We have a mild preference for (1) now and (2) when leg 3 is needed — (1) costs nothing and
makes the current cohort behaviour describable.

### Cross-impl question worth asking with it

**go's gate and ours now differ, and neither is wrong under the text.** go probes over a
reentry binding; py probes after a ping. A counterpart go will probe and py will not is
conformant at both seats. Worth asking rust what they gate on before the ruling, because the
third answer is the one that tells you whether this is a two-reading divergence or a
three-reading one — and worth checking whether go's binding is as unconditional as ours, since
if it is, go's gate is vacuous too and their green says nothing about it.

---

## SA-PY-67 — §1.8 requires forwarding the original bytes; nothing says what a peer owes for the bytes it structurally cannot keep

**Status:** 🟡 **Open — routed 2026-10-01 with the byte-fidelity fix. py preserves the bytes
of every entity `data` that decodes to a map or an array, and cannot preserve a bare
scalar's.**

**Sections:** `ENTITY-CORE-PROTOCOL` §1.8 (strict entity fidelity) vs `ENTITY-CBOR-ENCODING`
§5.4 / §4.11 row (5a), which rules **one** of ECF's six canonical-form rules on receipt

**The ask, in one sentence:** §1.8 says *validate the hash, then trust it; store the original
bytes; forward them as-is* — so a received entity whose `data` is **not** canonical ECF must
be admitted; but §4.11 rules only the **tag** arm on receipt, and no row says what a peer owes
for a non-canonical encoding it is unable to preserve.

### What makes this a real question rather than a tidy-up

It cost a remote DoS and 842 cascaded FAILs on the cohort gate, in this peer, on 2026-10-01
(`entity-core-go`'s `tree_operations.merge_noncanonical_byte_fidelity`). The defect was ours
and it is fixed. The *unruled* part is what remains after the fix:

- **Admission is only implied.** A peer that computes the hash from the decoded value refuses a
  conformant sender with `400 hash_mismatch`, and under §5.2a that refusal **closes the
  connection**. The refusal is wrong, but nothing states the positive rule — *"a received
  entity whose `data` is valid CBOR but not canonical ECF MUST be admitted"* — in a sentence a
  conformance vector can cite. §4.11's tag row is the only on-receipt canonical-form rule in
  the corpus, and it is the one arm where refusal is correct.
- **The obligation is not uniform across languages, and nothing acknowledges it.** go and rust
  decode an entity's `data` into a raw byte slice, so §1.8's three clauses are one mechanism.
  A decoder that returns native values (`cbor2`, and every dynamic-language binding) has to
  carry provenance deliberately — and **cannot carry it for a scalar at all**: you cannot
  attach an attribute to an `int`. py now wraps a map or array `data` in a byte-preserving
  `dict`/`list` subclass; a `data` that is a bare non-minimally-encoded integer still
  round-trips to different bytes.

### The two questions, in the order they matter

1. **Does any conformance vector carry an entity whose `data` is a bare scalar in a
   non-canonical encoding?** If yes, the gap is a live divergence and the remedy here is a
   side channel on the entity model plus a wire-dict key — invasive, but bounded. If no, say so
   normatively, because *"no vector drives it"* and *"it is admissible"* are different claims
   and only one of them is a rule.
2. **Is a peer that cannot preserve the bytes permitted to refuse, and with what code?**
   `hash_mismatch` is the code it reaches for today and it is a lie: the hash is correct for the
   bytes that arrived. If refusal is permitted at all it needs its own §4.11 row; if it is not,
   §1.8 should say that preservation is a MUST with no escape, which tells a clean-room
   implementer in a dynamic language that the entity model needs a raw slot **before** they
   discover it as a DoS.

### What we did in the meantime

`ecf_decode` wraps the `data` of every map carrying both `type` and `data` siblings in a
`RawDict` / `RawList` holding its exact wire bytes, and `ecf_encode` writes that provenance
back out verbatim (`packages/entity-core/src/entity_core/utils/ecf.py`). Keyed on the shape,
so the frame's root, its `included`, and a `source_envelope` nested inside a `params` field are
all covered by one derivation. The scalar residual is pinned by
`tests/unit/test_ecf_raw_byte_fidelity_1_8.py::TestTheDecodePreservesTheBytes::
test_a_scalar_data_value_is_left_alone` so it is a recorded decision rather than a surprise.

### Cross-impl question worth asking with it

**Neither sibling has to decide this, which is why it is unruled.** A vector that drives a
non-canonical *scalar* `data` would be green in go and rust and red here — and the first run of
the map-shaped version of exactly that vector took this peer's whole pass 1 down. Worth
measuring what the corpora actually contain before ruling, in either direction.

---

## SA-PY-66 — §4.11 row (5a) says *"in a data-field position"*; ECF §6.3 forbids tags **at any depth**, and the two widths differ on a real input

**Status:** 🟡 **Open — routed with 0.8.2.26's absorption. py implements the WIDER refusal
(any depth) and says so at the call site.**

**Sections:** `ENTITY-CORE-PROTOCOL` §4.11's new tag-policy row (0.8.2.26 `DR-3`) vs
`ENTITY-CBOR-ENCODING` §5.4 / §6.3

**The ask, in one sentence:** `.26`'s new row is scoped *"a CBOR major-type-6 item in **a
data-field position**, in bytes that DO decode"*, while ECF §6.3 forbids tags **at any
depth** — and a tag wrapping the envelope itself, or sitting on a structural key, is inside
one width and outside the other.

### The input that separates them

**Tag 55799**, the CBOR self-describe marker, wrapping the whole payload. It is the one tag
a real encoder emits by accident — several CBOR libraries offer it as a flag — and it is
*not* in a data-field position by any natural reading: it wraps the envelope, above `root`.

This is not hypothetical for this seat. `ecf_decode`'s own docstring records that cbor2
silently strips tag-55799 and that the strip *"broke hash check on any entity whose `data`
field carries that marker, surfaced by `tag_reject.4` in the v1 conformance corpus."* So the
corpus already has an opinion about 55799 and §4.11's new row does not obviously reach it.

### Why the width matters rather than being a nit

The two widths give **different codes for the same bytes**, which is the exact failure `DR-3`
was written to fix one row over:

* narrow reading — a 55799-wrapped envelope is **not** row (5a), so it falls to the framing
  row: `400 invalid_request`, *"your bytes are un-parseable"*, which is false (they parse).
* wide reading — it is `400 non_canonical_ecf`, *"re-encode without the tag"*, which is the
  caller's actual remedy.

`DR-3`'s own justification is *"the code selects the caller's remedy, so a code that is
merely in the right family is still wrong."* Under the narrow reading that argument is
violated by the row the argument produced.

### What py does in the meantime

Refuses **at any depth** — `contains_cbor_tag` walks values *and map keys* — on the wide
reading, because ECF §6.3 is unconditional and because the narrow reading is the one that
re-creates the wrong-remedy defect. Documented at the call site
(`entity_core/utils/ecf.py::contains_cbor_tag`, *"Scope"* rubric) so the choice is findable
rather than inferred.

⛔ **And that sentence was false when this entry was first drafted, which is why the entry
is worth reading.** The first draft of this filing asserted the wide reading as *what py
does*. Checked against the tree before routing: a 55799-wrapped envelope decoded to a
`CBORTag`, **which is not a dict**, so the non-map arm fired **first** and answered `400
invalid_request`. py was on the **narrow** reading — not by choice, but by the order of two
adjacent checks, with no line anywhere stating a position.

The ordering is now explicit and structural (`admit_decoded_frame`: tag arm, then non-map
arm, then hashes), with the `\xf6` control pinning that an ordinary non-map payload still
takes the framing code. *A filing is a claim about your own tree, and it is the claim in a
filing nobody checks — because the filing is framed as not knowing the answer.*

**Deliberately NOT extended past the tag arm.** The other five canonical-form rules
(indefinite lengths, non-minimal arguments, float minimization, map-key order, `undefined`)
are *not* enforced on receipt here: §1.8 requires storing and forwarding the **original
bytes**, and no corpus row tells a peer which code to use for those. Adding an arm is a wire
decision and needs its own §4.11 row first.

**Requested:** row (5a) states its width explicitly — either *"at any depth, per
`ENTITY-CBOR-ENCODING` §6.3"* (which we believe is right and is what §6.3 already says), or
an explicit carve-out saying a structural tag is the framing row after all, with the remedy
argument addressed.

⚠ **Cross-impl question worth asking with it:** go and rust get this refusal from a **typed
decoder**, which errors on a tag wherever it appears — so both are almost certainly on the
**wide** reading already, without having chosen it. If so the narrow wording describes no
implementation, and this is the `SA-PY-41` shape again: a row whose scope is set by what a
typed language does for free, written as though it were a scoping decision.

---

## SA-PY-65 — `EXTENSION-TREE` §2.2a's `resource`-required column contradicts §4.2, and §3.3's own test

**Status:** 🟡 **Open — routed with 0.8.2.25's absorption. py has NOT changed behaviour on
the contradicted rows and pins today's answer with this filing named.**

**Sections:** `EXTENSION-TREE` v4.11 §2.2a (new) vs §4.2, §5.2, the `create`/`destroy`
operation bodies, and `ENTITY-CORE-PROTOCOL` §3.3

**The ask, in one sentence:** §2.2a declares `diff`, `merge`, `create` and `destroy` as
`resource` **required**, and for three of those four the operation's own section says or
implies otherwise — while §3.3 delegates authority to *"each operation's own
specification"*, so the two normative statements disagree about which one that is.

§2.2a is exactly the right fix for the right problem: *"the field is not inferable from a
handler's source, and three independent implementations inferred three different answers
from this paragraph alone."* py was the seat that inferred **13**. The table closes that.
The `get` / `snapshot` / `extract` rows are unambiguous and are implemented here.

**The four required rows are where it does not hold:**

- **`diff` — §4.2 says the opposite, in words.** *"Diff operates on stored snapshots — no
  path-level authorization. **The `resource` field is optional**; when omitted,
  handler-scope authorization (§11) suffices."* Its parameters are two `system/hash`
  values. §11's own table also still reads *"`diff` — operates on stored snapshots; no
  path-level check."* §2.2a says `required`.
- **`create` / `destroy` — nothing for a target to name.** Their params are a
  `system/tree/config` carrying `tree_id` and a bare `primitive/string` tree id; neither
  operation body shows a `resource` at all. §3.3's own test excludes them: *"an operation
  that **targets no entity binding** carries no requirement: `system/quorum:verify` takes
  both operands in `params` and binds nothing, so a `resource` would have nothing to
  name."* A tree id is not a path binding.
- **`merge` — this one is fine.** §5.2's EXECUTE line is
  `resource: {targets: [<target_prefix or paths>]}`, so `required` is a coherent
  tightening (it removes the `target_prefix` params fallback). No objection.

**Why this is worth a filing rather than a local reading.** The rows are not cosmetic: under
§2.2a's column an **absent** `resource` on `diff` MUST be `400 path_required`, so a peer
implementing the table refuses `diff(base, target)` — the only call shape §4.2 documents.
Two conformant peers reading the two sections reach opposite answers on a request that
appears in the extension's own examples.

**And it is the standing summary-table-drift law with the two documents merged into one.**
`SDK-EXTENSION-OPERATIONS` drifted from the extensions it summarized (SA-PY-2/-3/-4/-5/-6,
ruled). Here the summary and the normative sections are in the **same file**, on the very
field the summary was added to declare — which removes the one cue that made the SDK
instances findable, because nobody diffs a document against itself.

**What py does in the meantime:** nothing. The three BROAD rows are implemented and driven
across a socket. `diff`/`create`/`destroy` keep their current resource-optional behaviour,
pinned by `TestTheRequiredColumnIsFiledNotImplemented` with this filing in the assertion
message, because refusing a call shape `entity-core-go` accepts would manufacture a
cross-impl divergence out of a contradiction — the error this repo exists to find.

**Requested:** either (a) §2.2a's `diff`/`create`/`destroy` rows move to `optional` +
`n/a` (and §3.3's "targets no entity binding" carve-out is cited there), or (b) §4.2 and
§11's sentences are withdrawn and the `create`/`destroy` bodies grow a `resource`. Also a
sentence saying which of §2.2a and an operation's own section wins, since §3.3 currently
names the latter.

---

## SA-PY-64 — `CORE-RESOURCE-TWO-EMPTIES-1`'s CONTAINS assertion is not expressible at `snapshot`

**Status:** ✅ **RULED 2026-09-16 in py's shape, 0.8.2.26 `DR-9`. Adopted as measured; no
behaviour change owed.**

`CORE-RESOURCE-TWO-EMPTIES-1` arm (a) is now **stated per RESULT TYPE**: a listing or
envelope result (`get`, `extract`) MUST assert the result CONTAINS a seeded binding; a
**digest** result (`snapshot`) MUST assert that *"the absent-case root of a SEEDED prefix
DIFFERS from the root of an EMPTY one"* — the exact discriminator this seat proposed, with
arch's own note that *"a check set MUST assert the form its result type admits and MUST NOT
require the CONTAINS form of an operation that returns a digest."*

Arm **(c)** was also closed in the same delta and it is worth carrying: it is
**DECLARED-NOT-YET-DRIVABLE** — zero operations in any tier declare `OPTIONAL-FILTER`, so a
check set MUST report it not-applicable **with the condition named**, never as passing and
never silently omitted.

Enforcement point (already present, unchanged):
`tests/integration/test_two_empties_across_the_socket_2_2a.py::
TestTheAbsentResourceStillGetsItsBroadAnswer::test_snapshot_absent_case_is_a_NON_EMPTY_snapshot`.

*(Original filing below, kept verbatim.)*

**Sections:** `ENTITY-CORE-PROTOCOL` §9 `CORE-RESOURCE-TWO-EMPTIES-1` arm (a) vs
`EXTENSION-TREE` §3

**The ask, in one sentence:** arm (a) requires that the absent-case assertion *"MUST be
that the result CONTAINS a seeded binding"*, and `snapshot`'s result is a single content
hash, so no conformant peer can satisfy the assertion as written.

The requirement's reasoning is right and worth keeping: *"a prefix with nothing under it
returns `count: 0`, which a peer that never reached the branch also produces."* That is a
real hole in a status-only row, and it is why this seat's rows read the payload.

It is expressible at **`get`** (a listing of names) and at **`extract`** (an envelope of
the entities themselves). It is not expressible at **`snapshot`**: §3 — *"A snapshot
captures tree state as a content-addressable entity"* — so the result is
`{root: <hash>}`, and a seeded path appears nowhere in it by design. Measured here: the
absent-case `snapshot` answers `200 {root: 0x44e0ee…}` and contains no path at any
conformance level.

**This is the standing *a prescribed vector is a claim that it discriminates* law**, with
the prescription written from the shape of the other two rows in the same table. The three
BROAD operations have three different result types, and one assertion was specified for
all three.

**What py does in the meantime:** drives the property in the representation `snapshot`
has — the absent-case root of a seeded prefix MUST differ from the root of an empty one.
Same property (*the branch was actually reached*), same failure excluded (*an empty
answer*), expressible at this operation.

**Requested:** arm (a)'s assertion is stated per result type — *contains a seeded binding
where the result enumerates bindings; differs from the empty-prefix result where the
result is a root hash.*

---

## SA-PY-63 — §3.3's non-lossy-projection rule states a MECHANISM where the invariant is the discriminator

**Status:** ✅ **RULED 2026-09-16 in py's shape, 0.8.2.26 `DR-8`. py's mechanism is named
PREFERRED; no behaviour change owed.**

§3.3 now states the **invariant** as the `[MUST]` — *"that projection MUST preserve the
discriminator between a genuinely ABSENT `resource` and a `resource` that was PRESENT and
narrowed to empty"* — and demotes the retain-the-raw-pair sentence to one of **two
sufficient mechanisms**:

> ① retain the raw pair … or ② **encode the distinction in the SHAPE of the narrowed
> value** … ⚠ **② is preferred wherever the representation admits it**, because ① hands
> every downstream consumer a second derivation of the effective set, which is the shape
> `F68` was landed to close.

② is what this seat shipped (`None` absent, `[]` present-and-emptied). Arch's own note
records the defect the filing named: *"an implementation that preserves the distinction by
shape satisfied the property and failed the letter, and obeying the letter would have
reintroduced the second-derivation defect."*

*(Original filing below, kept verbatim.)*

**Sections:** `ENTITY-CORE-PROTOCOL` §3.3 (the 0.8.2.25 non-lossy-projection `[MUST]`)

**The ask, in one sentence:** the rule's imperative is *"**retain the raw pair** when
narrowing would empty it"*, and its next sentence gives the actual property — *"what
survives is the discriminator"* — which a seat can satisfy without retaining the raw pair
at all.

py narrows at the gate (F68) and preserves the discriminator in the **shape of the
narrowed value**: `None` when `EXECUTE.resource` was absent, `[]` when it was present and
narrowing emptied it. The effective set is identical either way, no consumer needs the raw
pair, and no subject changes — the invariant the sentence names is met exactly.

**Why the mechanism form is the wrong one to state as the `[MUST]`.** Retaining `targets`
and `exclude` past the authorizer hands every downstream consumer a **second derivation**
of the effective set, which is the defect F68 was landed to close (*"when a rule says two
parties must derive the same set, the enforcement is ONE derivation, not two agreeing
ones"*). So a seat reading the imperative literally would be instructed to reintroduce
F68's shape in order to comply with a rule it already satisfies — and a seat auditing us
against the literal sentence would file a false finding.

**This is the standing *a remedy names a layer, and the layer is the claim to check* law**
(F68's own entry, and `FM-1d`'s `bad_request` precedent), arriving inside a `[MUST]` rather
than inside a routing packet. The distinction matters more here than usual because the
rule is *about* a structural property, so implementers will read it structurally.

**What py does in the meantime:** preserves `[]` vs `None` at all three seams, driven
across a socket for the inbound one and pinned structurally for the two outbound ones.

**Requested:** the `[MUST]` is stated as the invariant — *the projection MUST preserve the
distinction between an absent `resource` and a present one whose effective set is empty* —
with "retain the raw pair" demoted to one sufficient implementation, beside "carry the
emptiness in the projected value".

---

## SA-PY-62 — `CORE-PREADMISSION-REFUSAL-1` arm (f) asks arm (a) for a property only half of arm (a) can deliver

**Status:** ✅ **RULED 2026-09-16 in py's shape, 0.8.2.26 `DR-2`. Adopted as described; no
behaviour change owed — py already carried the split as `stream_synchronized`.**

Arm (a) is **split into `(a1)` / `(a2)`**: whole-but-undecodable leaves the stream
**synchronized** and *"the close afterwards is the peer's own choice"*; truncated leaves it
**desynchronized** and *"the close is FORCED, not chosen"*. §9 arm **(f)** now binds **only
the members whose frame was consumed whole** — `(a1)`, `(b)`, `(c)`, `(d)`, `(e)` — and
**`(a2)` is EXEMPT, structurally**, with *"a check set MUST NOT assert (f) over (a2)"*.

Filed independently by this seat and by `entity-core-rust`; arch's note records that *"all
three ground-up implementations already carry the split in code; the text did not."*

⛔ **2026-12-09: the filing's arm-(c) paragraph below was wrong, and py's code kept it after
the ruling did not.** The ruling binds (f) to (c), and rightly: the length prefix completed, so
the body can be **skipped**, read and discarded in bounded chunks, never buffered or decoded,
which is all §4.10(a) refuses. py answered `413` and closed until go's
`core_preadmission_multiplex_inflight_survives` (c) measured it (go `-09-b` G-09b-2; go and
rust closed too). The serve loop now answers at the prefix, skips the body and stays
(`skip_frame_body`), and
`test_an_oversize_frame_between_two_valid_ones_costs_neither_a_response` drives it.

⚠ **The check-set half was verified here rather than assumed:** py's arm-(f) class is
`TestArmFTheConnectionSurvivesASYNCHRONIZEDRefusal` and its truncated class asserts no
multiplex property, so this tree does not assert (f) over (a2) and needs no retraction.

*(Original filing below, kept verbatim.)*

**Sections:** `ENTITY-CORE-PROTOCOL` §4.11, §4.10(a), §9 `CORE-PREADMISSION-REFUSAL-1`

**The ask, in one sentence:** §4.11 says *"whether the peer closes the connection
afterwards is its own choice"* and §9 arm **(f)** requires that arm **(a)** — *"a truncated
/ un-parseable CBOR frame"* — not cost an admitted in-flight request its response, and
those two can only both hold where the refusal left the stream **synchronized**.

§4.11 is right, and the class it names is real — this seat was one of the three
implementations that answered the framing arm differently. The gap is that arm (a) bundles
two frames with opposite stream dispositions:

- **un-parseable CBOR, payload whole** — a complete length-prefixed frame was consumed, so
  the next read starts on a frame boundary. The connection can survive; arm (f) applies and
  py now satisfies it.
- **truncated** — the sender declared `length` and sent fewer bytes. There is no next
  boundary to find, so a peer that kept reading would parse the following frame's head as
  this frame's tail. **The close is forced, not chosen**, and arm (f) is unsatisfiable on
  this half at any conformant peer.

**Arm (c) has the same shape and is worse**, because §4.10(a) is the section that makes it
so: oversize is detected **at the length prefix** with `length` bytes still in the socket,
and draining them to resynchronize is exactly the unbounded read §4.10(a) exists to refuse.
So a peer cannot both answer `413` and keep the connection usable.

**Why this is not a quibble.** Arm (f) is the arm §9 marks *"nothing else implies … MUST be
driven on its own"*, so it will be built as a portable oracle, and a harness that drives it
with a **truncated** frame scores a conformant peer red. `entity-core-go` reached the same
distinction independently from the implementation side — their packet separates *"a
whole-but-undecodable frame … `continue`, the stream is synchronized on the next
boundary"* from *"a genuine transport break (truncated payload, reset) still closes"* — so
two seats have now derived a split the arm does not carry.

**What py does in the meantime:** `FramingError` carries
`(status, code, stream_synchronized)`; the serve loop stays on a synchronized refusal and
closes on a desynchronized one, and each disposition is driven over a socket.

**Requested:** arm (a) is split into (a1) whole-but-undecodable and (a2)
truncated/incomplete-prefix, with arm (f) scoped to (a1) and to the wrong-root-type and
resolution-integrity arms — every member whose frame was consumed whole. And §4.11's *"the
close is its own choice"* gains the qualifier it needs: the choice exists where the frame
was consumed whole, and is forced otherwise.

---

## SA-PY-61 — N4's decode boundary has one arm and a real one has two

**Status:** ✅ **CLOSED 2026-09-15 — RULED IN THIS SEAT'S SHAPE at 0.8.2.25 (§5.2a).**

> *"⚠ **The code above is THIS arm's, not the class's `[MUST]`** (0.8.2.25). `400
> hash_mismatch` answers a **resolution-integrity** refusal — a `included` key that does
> not bind to its entity. It is the wrong answer for bytes that were never hashed: a frame
> that does not decode into an Envelope at all is **`400 invalid_request`** (§4.7,
> §4.11). … Answering `hash_mismatch` to a truncated payload is the same
> code-under-the-wrong-reason defect this revision corrected when it refused
> `non_canonical_ecf`, arriving one boundary earlier inside the correction itself."*

The ruling adopts this filing's argument verbatim, including the
`non_canonical_ecf`-parallel it was built on. py's interim behaviour was the ruled
behaviour, so no code changed; `test_a_framing_failure_is_not_reported_as_a_hash_problem`'s
"if arch rules otherwise this row flips" caveat is discharged, and §4.11 is now the
normative home for the whole class (see `test_preadmission_refusal_4_11.py`).

**Original filing, for the record:**

**Sections:** `ENTITY-CORE-PROTOCOL` §5.2a (the `N4` block, 0.8.2.24)

**The ask, in one sentence:** N4 says a peer refusing at the decode boundary *"MUST emit the
coded response above"*, and the response above is **`400 hash_mismatch`** — but a real decode
boundary refuses for two different reasons, and only one of them is a hash-binding failure.

py's `recv_envelope` raises for (a) **undecodable CBOR** — a truncated or malformed payload —
and (b) **a false hash binding** (`validate_entity_hash`). Read literally, N4 answers
`hash_mismatch` to a caller whose bytes were truncated. **That is the defect arch corrected in
this same delta when it refused `non_canonical_ecf`:** *"the remedy the code selects sends an
honest caller to the wrong layer."* *Check your hashes* is the wrong instruction for *your
bytes are malformed*, and it is wrong in the same direction and for the same reason.

**`entity-core-go` does not face the choice**, which is why it did not surface there: their
edit is at `validateRecv → ValidateAll`, the hash step alone, and their own note says *"every
`ValidateAll` failure is a hash-binding failure."* True of that function. py's boundary is one
function earlier and carries both.

**What py does in the meantime:** `hash_mismatch` for the hash-binding arm (N3's actual
subject), **§3.3's declared 400 default `invalid_request`** for the framing arm. Pinned at
today's answer with this filing named in the assertion message
(`test_decode_boundary_refusal_n4.py::TestTheFramingArm`), so a ruling flips a row rather than
looking like a regression. Not settled locally: the N4 half is not in doubt either way — a
coded frame is owed and a bare close is not one — so only the *code* on the framing arm is
open, and inventing a divergence on it would be the error this repo exists to find.

**Suggested shape:** one clause distinguishing the two, e.g. *"a refusal whose cause is a false
hash binding answers `hash_mismatch`; a refusal whose cause is that the frame did not decode
answers §3.3's generic `invalid_request`."* Both remain decode-boundary refusals and both remain
subject to N4's emit-and-correlate obligation.

---

## SA-PY-60 — §5.2's scope-type ruling has two clauses, and "drop the field" discharges only the first

**Status:** ✅ **CLOSED 2026-09-14 — clause 2 WITHDRAWN at 0.8.2.24 (`N1`). The filing was
answered against us, for a reason worth keeping: a peer that does not read `scope.type` cannot
observe a contradiction in it, so the refusal obliged re-introducing the exact field whose
absence is the safety property. `entity-core-go`'s "CONFORMS, no code change" was right and
py's refusal was the change owed — removed at `411e093`. Three parties reached the withdrawal
independently (keystone's 45-peer wire census: `403` on zero of 40 driven; go's three-way
source read; arch's own line-reads). The work is not wasted: building the refusal is what
reached the real boundaries — absent ≠ contradiction, and the unit of malformedness is the
token — and it is what showed the clause was mechanism-shaped from the inside.**

*Original filing below, kept as written.*

**Status (at filing):** 🟡 **Open — py refuses (`e3e247f`); `entity-core-go` drops and filed J4 as
"CONFORMS, no code change". One of the two seats owes a change and the text decides which.**

**Sections:** `ENTITY-CORE-PROTOCOL` §5.2 "Scope types" (0.8.2.22, the J4 delta)

### The two clauses

> **The scope type is a property of the DIMENSION and is supplied by the call site `[MUST]`**
> … An implementation MUST NOT take the dispatch type from a received entity's `scope.type`
> field. **A received `scope` whose declared `type` contradicts its dimension is a malformed
> token and MUST be refused `403 capability_denied` `[MUST]`**

Clause 1 forbids *reading* the field. Clause 2 requires *refusing* a token that carries a
contradicting one. They are different obligations and only clause 1 has a mechanism attached.

### What each seat did, and why both look conformant from inside

| seat | mechanism | clause 1 | clause 2 |
|---|---|---|---|
| `entity-core-py` (before `e3e247f`) | type derived from the dimension name (`_SCOPE_TYPE_BY_DIMENSION`) | ✅ structurally | ❌ silently ignored |
| `entity-core-go` | `types.CapabilityScope` has no `Type` field; dropped at decode | ✅ structurally | ❌ silently ignored |

Both seats satisfy clause 1 **by never having built the defect**, and a seat that satisfies a
rule structurally has nothing to write — so the natural disposition is *"conforms, no code
change"*, which is exactly what go filed. The reading is not careless: it is what you reach
if the first clause is the one you can act on.

**Dropping is not refusing.** A peer that ignores a contradicting `type` accepts a token the
specification calls malformed. Nothing about clause 1's mechanism produces clause 2's
`(403, capability_denied)` pair.

### What we did

Refused, per the standing posture of building the ruling and reporting what building it finds.
`grant_declares_a_contradicting_scope_type` fails the grant closed in all four grant loops, so
no grant matches and the existing refusal path answers `403 capability_denied` — the ruling's
pair, with no second error path to maintain.

Two boundaries the implementation has to get right, and both are places a "be stricter" fix
errs:

- **An absent `type` is not a contradiction.** Every capability this cohort mints omits the
  field. A guard treating absence as malformed refuses the entire ecosystem while reading as
  strict.
- **The unit is the token, not the axis — and not the capability.** A mistyped `peers`
  dimension must refuse a *resource* read too (else the refusal is scoped to the axis rather
  than to the token, which is not what "malformed token" means). But a sound grant beside a
  malformed one still authorizes, or one bad entry silently revokes every other grant a caller
  holds.

### What upstream could rule

1. **Clause 2 binds as written** — go owes the refusal, py is conformant, and the check set
   gains a vector (a grant with a contradicting `type` on each of the four dimensions).
2. **Dropping discharges it** — then clause 2 is describing what a peer that *does* read the
   field owes, and it should say so, because as written it is addressed to every peer and two
   of two ground-up seats read it as addressed to none.

We have no stake in which; (2) costs us a revert of one guard. What matters is that the two
seats currently disagree on the wire for a token either could receive, and neither seat's
suite can see it — this is not observable without a vector that *sends* a contradicting type,
and nobody sends one by accident.

### Why no instrument found it

The field is absent from every minted capability in all three trees, so there is nothing to
observe: a dimension nobody populates cannot diverge, and a rule about it is tested only by a
probe written against the sentence. Same shape as the `protocols` field before 0.8.2.x — *a
field with no producer anywhere in the cohort is not a converged field, it is an unmeasured
one, and the first seat to implement it creates the divergence rather than finding it.*

**Enforcement point:** `tests/integration/test_scope_type_is_a_dimension_property_j4.py` —
both clauses, all four dimensions, the absent-type rows, and the two unit boundaries.
Mutation (return `False` instead of `True`, i.e. go's disposition) reddens exactly the six
clause-2 rows.

---

## SA-PY-59 — `EXTENSION-REVISION` never says which of its nineteen operations are path-authorized, and both ground-up seats derived the same 16

**Status:** 🟡 **Open — py moved 8 → 16 to match go (`8d920c4`); the residual three are
pinned at today's answer, not closed.**

**Sections:** `EXTENSION-REVISION` (all of §4) · `ENTITY-CORE-PROTOCOL` §5.2 / §6.3 / §6.8

Revision's nineteen handler operations all take their prefix from **`params.prefix`**. The
module reads `ctx.resource_targets` **zero times** (measured, and asserted structurally), so
§5.2's resource arm — conditioned on `resource_target is not null` — never runs for a caller
that simply omits the `resource` field. `check_path_permission` on the params prefix is
therefore *the only* thing authorizing a path, and **the corpus never enumerates which
operations must perform it.**

Both ground-up seats derived the set operation by operation, and both arrived at **16 of 19**,
with the same three absent:

| unchecked at BOTH seats | what an unauthorized call does |
|---|---|
| `find-ancestor` | discloses DAG structure across prefixes |
| `config` | writes the revision configuration of any prefix |
| `merge-config` | writes the §5.1 `pattern` → strategy map of any prefix |

`merge-config` is the one that is not merely a disclosure: the strategy map decides which
side wins a merge, which decides the merged bytes, which decides the **version root**. An
unauthorized write there changes what a later `merge` computes.

**Two seats converging is evidence about implementers, not about the text.** Neither seat has
a sentence to point at; both have a list they built by reading nineteen functions. What is
owed is one table in §4 naming, per operation, the permission and the subject — the same shape
`EXTENSION-TREE` §11 already carries for the tree handler (*"`diff` — operates on stored
snapshots; no path-level check"*), which is exactly the artifact that let 0.8.2.21's sweep
reason about `diff`'s exemption at all.

**Not unilaterally closed here.** Refusing where `entity-core-go` accepts manufactures a
cross-impl divergence out of a corpus gap. Pinned at today's measured answer by
`test_revision_unchecked_operations.py::TestTheThreeBOTH_SEATS_LEAVE_UNCHECKED`, whose
assertion message carries the retirement condition (*check go still agrees before shipping a
17th*) so the row fails loudly if a later seat drifts rather than decides.

**What py fixed in the meantime** (`8d920c4`): the eight it was missing relative to go —
`log`, `status`, `diff`, `fetch`, `fetch-entities`, `branch`, `tag`, `push`. `diff` was the
widest: it returns every changed path **and content hash** between two versions, the same
disclosure shape as the `snapshot` + `diff`-against-empty composition 0.8.2.21's H1 sweep
exists for, reached through a handler that sweep does not touch and **without needing an
exclude at all**.

---

## SA-PY-58 — §6.3's `handler_pattern` is a per-call-site LITERAL, the corpus writes two of them, and the census models it as one cell

**Status:** 🟡 **Open — the three sites the corpus names explicitly are landed
(`fdc6085`); the QUERY divergence (SA-PY-57) and the census axis are routed.**

**Sections:** `ENTITY-CORE-PROTOCOL` §6.3 · `EXTENSION-SUBSCRIPTION` §2.3 ·
`EXTENSION-HISTORY` §4.2 · `EXTENSION-COMPUTE` §7.2 · `EXTENSION-QUERY` §5.2 step 6b

§6.3's signature filters the caller's grants by `handler_pattern` **before** their
`resources` scope is read, so a grant scoped to a different handler is discarded without
ever being consulted. **The argument is not derivable from the dispatch — it is written as
a literal at each call site, and the corpus does not write the same literal:**

| site | literal | subject being authorized |
|---|---|---|
| SUBSCRIPTION §2.3 | `"system/tree"` | the tree read `include_payload` would push |
| HISTORY §4.2 | `"system/tree"` | the target path |
| COMPUTE §7.2 (`compute/lookup/tree`) | `"system/tree"` | the impure read |
| QUERY §5.2 step 6b | `"system/query"` | the per-result read filter |

**What is owed:** §6.3 documents the parameter and never says *who chooses it*. It reads as
a property of the dispatch (and every implementation will supply the dispatching handler if
it is not told otherwise — this one did, at three of four sites). The sentence owed is that
**the handler frame is the handler that OWNS the operation being authorized, not the handler
running the check**, with the four call sites above as the worked examples. Without it, the
argument is a per-extension convention discoverable only by reading four extensions.

**Why it matters more than a wrong constant:** the frame runs *upstream of every dimension*.
A peer with a perfect matcher and the wrong frame answers DENY on a conformant caller and
has no dimension to attribute it to — which is exactly how it was mis-diagnosed
(see the "how it was found" note below).

**Measured here** (`tests/integration/test_handler_frame_of_the_6_3_check.py`): a caller
holding §2.3's own described shape — `{system/subscription: subscribe}` **plus**
`{system/tree: get}`, separate grants, which is the only shape under which §2.3's argument
(*"a caller may legitimately hold `subscribe` without `get`"*) has any content — was refused
`403 payload_unauthorized`. History `query` refused the same shape `403 access_denied`. And
`compute/lookup/tree` omitted the argument entirely, which passes `None` and disables handler
filtering: the **widening** direction, where a grant scoped to any handler at all authorized a
tree read.

**How it was found, and this is the routable half.** `entity-core-go`'s
`include_payload_overlapping_exclude` arm measured go 403/200 · rust 403/200 · **py 403/403**
and routed the divergence to arch as an open question about §2.3's *pattern-subject*
semantics (their **Q2**), offering two candidate causes: py denies any non-concrete subject,
or py qualifies the resource differently. **Neither.** It is this argument, and §2.3 already
names it. The arm is the only one of the cohort's nine narrow-cap vectors that mints a
**split** capability; the other eight mint a single grant whose `handlers` scope covers the
dispatching handler, so they match under either frame and are structurally blind to it.

**Census consequence (→ `entity-core-keystone`).** `tools/scope-cell-table.py` models
**L2** (`check_path_permission`) with `subject: "value"` and
`polarities() -> ("include", "grant-exclude")`. Two corrections fall out:

1. **L2's `handlers` subject is a spec literal, not a request value.** `L2-HAN-IN` is one
   cell standing for four call sites that do not agree on it. Driving a check against one
   credits the cell and says nothing about the other three — and F73(a)'s
   *"driven, never name-mapped"* rule does not help, because the problem is not the mapping.
2. **L2's subject is not always concrete.** §2.3 hands it a pattern (§3.1), so L2 needs
   L1-`resources`' `grant-exclude/pattern` polarity. It does not have it, which means the
   cell SA-PY-56's defect lives in **is not in the 640 product at all** — an absent cell,
   invisible to the instrument that counts cells, which is the absent-arm law one level up.

---

## SA-PY-57 — QUERY §5.2's pseudocode and §747's prose name different handler frames, and go and py each implemented one

**Status:** ✅ **RULED — `"system/tree"`, ruled by arch 2026-09-13, delivered to py 2026-12-07** (arch
`ROUTING-2026-12-07-h-entity-core-go-entity-core-formalization-FOUR-FRAME-AND-CEILING-FIXES-RIDE-THE-PASS-AND-PY-S-SA-PY-57-WAS-RULED-IN-SEPTEMBER-AND-NEVER-REACHED-PY`
§3, relayed in full by go `ROUTING-2026-12-07-j-entity-core-rust-entity-core-py-THE-LAST-PASS-BEFORE-THE-FOLD-BY-ID-SA-PY-57-IS-RULED-AND-A-REVOKED-COMPUTE-INSTALLATION-MUST-STOP`
§2). The query's per-result read is a tree read: `EXTENSION-QUERY` §5.2 step 6b (both scopes) passes
`"system/tree"`, §5.5.2 says *"as tree listing is"*, and core §6.3 *The handler frame* puts the frame at
the handler that **owns** the access. **Built:** `_execute_query` step 6b passes
`handler_pattern="system/tree"`, and `HandlerContext.check_caller_permission`'s docstring table reads the
same for all four sites. The pin below is replaced by row **Q-1**
(`tests/integration/test_handler_frame_of_the_6_3_check.py::TestQueryReadsEachResultInTheTreeFrame`),
which go's oracle also carries on the wire as `query.query_result_read_is_a_tree_read`. **What py's reading
cost:** a caller holding only a query grant over `app/*` was given `app/*` results it had no tree read for
(a disclosure), and a caller holding the tree read got none. **The lesson is about routing, not the text:**
the ruling sat at go for three months because it was written to go and never relayed.

*The entry as filed:*

**Sections:** `EXTENSION-QUERY` §5.2 step 6b vs §747 · `ENTITY-CORE-PROTOCOL` §6.3

§5.2's pseudocode writes the per-result path filter as
`check_path_permission("get", candidate.path, ctx.capability, "system/query", ...)` — the
**own-handler** frame, and the corpus's only instance of one at a per-entry read filter.
§747 describes the same filter as *"same pattern as tree listing"*, which is the
`"system/tree"` frame every other extension writes (SA-PY-58).

- **`entity-core-py`** implements §5.2's pseudocode: `"system/query"`.
- **`entity-core-go`** implements §747's prose: `"system/tree"`
  (`ext/query/handler.go`, `CheckPathPermission("get", path, capData, "system/tree", …)`).

Both are faithful to a sentence of QUERY. The observable difference: a caller whose `get`
lives in a `system/tree`-scoped grant gets results from go and **none** from py; a caller
whose `get` lives in a `system/query`-scoped grant gets the reverse. Neither is a defect
against its chosen reading, so **nothing was changed here** — inventing a convergence out of
a corpus contradiction is the error this repo exists to find, and the direction of the fix is
arch's call.

**No vector can see it.** `entity-core-go`'s `query_bulk_read_cap_filter` mints one grant
whose `handlers` scope names **both** `system/query` and `system/tree`, so it matches under
either frame — the *"the two vectors a row's author writes are the two on which the readings
agree"* shape, with a single grant covering both arms at once.

**Pinned** by `test_handler_frame_of_the_6_3_check.py::
TestQueryIsTheOneSiteTheCorpusFramesDIFFERENTLY`, whose rows assert the measurement rather
than the correctness and name this entry in the assertion message, so a later sweep that
"fixes the class everywhere" has to argue for moving it.

---

## SA-PY-56 — §6.3's `check_path_permission` has no pattern arm, and §2.3 routes a pattern into it

**Status:** 🟡 **Open — behaviour landed (fail-closed, a transcription of §5.2's arm), the
sentence is owed.**

**Where:** `ENTITY-CORE-PROTOCOL` §6.3 `check_path_permission` pseudocode ·
`EXTENSION-SUBSCRIPTION` §2.3 (v3.13) · `ENTITY-CORE-PROTOCOL` §5.2's `is_pattern(ct)` branch.

### The gap

0.8.2.21's `H1`/`G-4` gave §5.2's `check_resource_scope` a **pattern arm**: a pattern target
overlapping a grant `exclude` must be carved out by the caller too, else DENY. §6.3's
`check_path_permission` did not get one, in any seat, and the reason is written into §6.3
itself — its subject is *"the path this handler is ABOUT TO TOUCH"*, which reads as concrete
by construction. Its pseudocode calls `matches_scope(canonical_path, grant.resources, …)`,
whose exclude loop is a pattern-against-value test.

**`EXTENSION-SUBSCRIPTION` §2.3 is a normative call site that supplies a pattern**, verbatim:

> when `include_payload` is set, the subscribe handler MUST additionally verify the caller's
> capability covers the tree read — `check_path_permission("get", resource_path,
> caller_capability, "system/tree", local_peer_id)` — and MUST reject the subscribe with
> **403 `payload_unauthorized`** if it does not.

The subscribe resource *is* a pattern (§3.1). So the exclude loop evaluates
`matches_pattern(concrete_exclude, pattern_string)` — an exact-string comparison no concrete
path can satisfy — and the exclusion carves out nothing.

### Measured here

A grant `resources: {include: ["data/*"], exclude: ["data/secret"]}` subscribed with
`include_payload: true` on pattern `data/*` and was **accepted**. Delivery performs no second
check (§2.3's subscribe-time check is the only gate, by design), so from then on the excluded
entity's **body** is pushed to the subscriber on every write to it. Worse than a read leak on
two axes: it is a **push** channel, and it carries the body rather than a name and a hash.

### Why no seat's vector reaches it

`entity-core-go`'s `include_payload_unauthorized` mints a **subscribe-only** capability with
no `system/tree` grant at all and asserts 403 — the *neither* arm. The *both* arm (a full
`get` grant → accept) is the other one everyone writes. The discriminating vector is the one
where the two authorities **disagree** — include covers the pattern, exclude carves a child
out of it — and it belongs to both arms at once, so neither arm's author writes it.

### What we did

Transcribed §5.2's arm to §6.3. **No rule is invented**: §5.2's arm is *for each grant exclude
overlapping the target, the caller must also exclude it (or a superset), else DENY*; §6.3 has
no caller-exclude channel, so `is_covered_by(cge, [])` is vacuously false and the arm reduces
to **overlap → DENY**. Enforcement point:
`tests/integration/test_pattern_subject_at_the_handler_level_check.py`, five mutation-verified
rows including a labelled non-discriminator and an over-refusal control.

### What upstream could rule

1. **Give §6.3 the pattern arm explicitly**, reduced as above. Cheapest, and it is what all
   three seats will otherwise each derive independently — or not derive, which is the current
   state.
2. **Or rule that §6.3's subject MUST be concrete**, and fix §2.3 to check something else (the
   pattern's *include* coverage plus a per-event check at delivery). This is the larger change
   and it moves an enforcement point, so it wants to be deliberate rather than implied.

Either way the corpus should say which, because *"authorize a pattern"* and *"authorize a
path"* are different questions and §6.3's parameter is named for the second.

### Owed to the cohort

Neither sibling has the arm at this site. Whether either is *reachable* depends on their own
call graph — go's subscribe path is the one to check first, since §2.3 binds every seat.

---

## SA-PY-55 — the listing filter's authority: §6.3/§6.7 say the caller's capability, §6.8's table says the handler's grant

**Status:** 🟡 **Open — implemented as the caller's capability, which is the only reading with
a security purpose.**

**Where:** `ENTITY-CORE-PROTOCOL` §6.3 (the *Listing filter* paragraph) · §6.7's
no-read-carve-out argument · §6.8's authority table (0.8.2.21).

### The contradiction

§6.3's filter paragraph: *"each entry MUST be individually checked against **the request's
capability**"*. §6.7 leans on exactly that when it refuses a read carve-out: *"The listing
filter already checks every returned entry individually against the request's capability,
which is the read path at its highest volume."*

§6.8's table, landed at 0.8.2.21 as a `[MUST]`, assigns authority by **who named the path**:

| the handler is about to touch | the authority is |
|---|---|
| a path **the handler derived** … a merge expansion, **a listing entry**, an autonomous write | **the executing handler's own grant** |

A listing entry is named, explicitly, in the handler-derived row.

### Why it is not merely editorial

The two readings are not close. The tree handler's own grant covers what it serves, so
filtering a listing against it **removes nothing** — a seat implementing §6.8's table
literally ships a filter that is vacuous by construction, passes every teeth control a
filter-exists test can carry, and discloses exactly what the filter exists to hide.

### The reading that reconciles them, offered rather than asserted

The two sections plausibly answer *different questions*: §6.8 governs the authority under
which the handler may **touch** a derived path, and the listing filter governs what the caller
may **see**. Both then bind, with different authorities, and neither paragraph is wrong — but
§6.3's pseudocode calls one function with one `capability` parameter, so the distinction has
nowhere to live in the code as specified.

### What we did

Implemented against **the caller's capability**: it is stated twice, §6.7's argument depends
on it, and it is the only reading under which the filter does anything. Pinned by
`test_bulk_read_per_entry_filter_6_3.py::TestTheAuthorityIsTheCallers`, which holds the
handler grant **open** so the row fails on a seat that reads §6.8's table literally.

### What upstream could rule

Say in §6.8 that the listing-entry row governs the handler's own read authority and that the
**disclosure** bound is separately the caller's capability per §6.3 — or strike *"a listing
entry"* from that row. One clause either way.

---

## SA-PY-54 — §5.2's pattern arm is normative pseudocode that three helpers exist only inside, and this seat had none of them

**Status:** 🟢 **Implemented as the spec writes it. Routed as a cross-impl census request, not
as an ambiguity — the text is clear and we were simply wrong.**

**Where:** `ENTITY-CORE-PROTOCOL` §5.2 `check_resource_scope`, the `is_pattern(ct)` branch,
plus `patterns_overlap` / `strip_wildcard` / `is_covered_by`.

### What we found

§5.2's own opening comment states two arms: *"For concrete targets: check grant include
coverage + not in grant exclude. For pattern targets: check grant include coverage + every
overlapping grant exclude must be covered by a caller exclude."* We implemented the first
and fell through to it for patterns. Measured, against
`include: ["/{p}/*"], exclude: ["/{p}/data/secret"]`:

| target | measured | §5.2 |
|---|---|---|
| `/{p}/data/secret` (concrete) | DENY | DENY |
| `/{p}/data/*` (pattern, spans the exclude) | **ALLOW** | DENY |

A caller neutralizes a grant exclude by **re-spelling its own target**, needing no authority
it does not already have. `F68`'s law with the spelling of the target as the vacuum-inducing
input.

### Why it stayed invisible

`patterns_overlap`, `strip_wildcard` and `is_covered_by` had **zero occurrences** in this
repo. The arm was not weak, it was **absent** — and an absent arm has no call site for a
reviewer to find, no code for a mutation to disable, and no grep token for a census to count.
Landing it broke **no existing test** among 4580, which is the same fact from the other side.

### The ask

**Not a ruling — a census.** This is exactly the shape that a wire probe cannot see unless
someone writes a *pattern* target, and nobody writes one by accident. `CORE-RESOURCE-
EFFECTIVE-1` arm (e) drives a single pattern target at a resource-**requiring** operation,
where §3.3 answers `malformed_resource` **before** this arm is reached — so the existing
vector set cannot discriminate a peer that has this arm from one that does not.

1. **Do `entity-core-go` and `entity-core-rust` implement the pattern arm?** A grep for
   `patterns_overlap` in each tree answers it in one command.
2. **If any seat does not, a conformance vector is owed** — a pattern target spanning a grant
   exclude, at a non-resource-requiring operation, with the caller-excludes-it-too row beside
   it as the discriminating control.

### What we did

Implemented `strip_wildcard` / `patterns_overlap` / `is_covered_by` verbatim from §5.2 and
wired the arm. Enforcement point:
`tests/integration/test_resource_scope_pattern_arm.py` — the bypass, the concrete-form
control that shows it was a divergence between two spellings of one request, both allow-arms,
the non-overlapping teeth row, and the row where the caller supplies *an* exclude but not the
overlapping one. Mutation-verified RED on exactly the two predicted rows.

*Noted in passing: §5.2 writes `matches_pattern(path, pattern)` and this module writes
`matches_pattern(pattern, uri)` — reversed, consistently, at every call site here. Not a
defect and not worth a ruling; recorded because transcribing the pseudocode literally into
this tree would invert every call.*

---

## SA-PY-53 — an id-scope `exclude` can match nothing too, and 0.8.2.21's rule cannot reach it

**Status:** 🟡 **Open — deliberately NOT invented locally.**

**Where:** `ENTITY-CORE-PROTOCOL` §5.4's 0.8.2.21 unmatchable-pattern MUST, against §5.2's
two scope types.

### The gap

0.8.2.21 rules that *"a capability any of whose scope patterns **canonicalizes to
`NEVER_MATCH`** MUST be refused"*, and that an unmatchable `exclude` excludes everything.
Both are written in terms of `canonicalize`.

**`canonicalize` is never applied to an id-scope dimension.** §5.2 says in terms that *"an id
dimension canonicalized is a conformance defect"*, and 0.8.2.16 corrected the pseudocode that
did it. So `operations` and `peers` — half the grant dimensions — are outside the rule's
reach as written.

**They have the same hazard.** `id_scope_pattern_matches` admits exactly `*`, a trailing
`/*` literal segment-prefix, and string equality. So an `operations` exclude of `*/foo`, or
`/*/*`, is a literal **no operation name can ever equal** — it carves out nothing, and the
grant is silently wider than its author wrote. That is H1's sentence with `operations`
substituted for `resources`.

### Why we did not just extend it

An unmatchable id-scope pattern is not `NEVER_MATCH`; it is an ordinary literal that happens
to be unsatisfiable. Refusing it at authoring would refuse capabilities `entity-core-go` and
`entity-core-rust` mint today, manufacturing a cross-impl divergence out of a spec gap —
the error this repo exists to find in other people's stacks.

### The ask

Rule whether the H1 obligation extends to id-scope dimensions, and if so **on what
predicate** — "canonicalizes to `NEVER_MATCH`" cannot be it. The candidate is *a pattern no
value in the dimension's domain can match*, which for id-scope is decidable: any pattern
containing `*` other than as a bare `*` or a trailing `/*`.

### What we did

`_PATH_SCOPE_DIMENSIONS` in `entity_core.capability.checking` scopes the authoring refusal to
`handlers` and `resources` and says why, naming this entry. Pinned at today's answer by
`TestTheIdScopeDimensionsAreNotCovered`, whose assertion message says the row flips together
with the constant when this rules.

---

## SA-PY-52 — 0.8.2.21 enumerates three fail-open exclude sites; the handler-level check is a fourth

**Status:** 🟢 **Fixed locally. Routed so the other seats census their own fourth site.**

**Where:** `ENTITY-CORE-PROTOCOL` §5.4's 0.8.2.21 `H1`, against §6.3 `check_path_permission`.

### What we found

0.8.2.21 names three sites: *"`matches_scope`'s exclude loop (every dimension of every
grant), `check_resource_scope`'s concrete arm, and the pattern arm which is fail-closed BY
ACCIDENT via a negated test."* All three were live here.

**`check_path_permission` (§6.3) is a fourth**, with its own `resources.exclude` loop, and it
was fail-open in exactly the same way. Measured: a grant excluding `*/secret` granted `get`
on `/{peer}/secret` through the handler-level check.

### Why the fourth site is not a footnote

0.8.2.20 **withdrew** the "defense-in-depth" characterization of this check and made it *the
enforcement* for any subject derived after dispatch — *"where the dispatch-level check can be
made vacuous by caller-controlled input it is not a primary check, and the handler-level
check is the enforcement."*

So a peer that fixes the three enumerated sites has fixed the fail-open on the dispatch path
and **left it live on the path that carries the guarantee when the dispatch path has been
made vacuous** — which is precisely the composition `F68` established is reachable. The two
rulings are four days apart and the second does not cite the first.

### The ask

1. **Add §6.3's exclude loop to `H1`'s enumeration**, so a seat working from the list
   censuses it.
2. **`CORE-EXCLUDE-UNMATCHABLE-1` should drive a handler-level path**, not only the dispatch
   check — otherwise a peer with the partial fix passes the vector.

### What we did

Fixed it, at the site, with the reason at the call site rather than in a commit message.
Enforcement point:
`tests/integration/test_exclude_unmatchable_and_params_path_total_82221.py::
TestTheFourthSiteArchDidNotEnumerate`, mutation-verified RED — and **no other row in the file
covers it**, which is the measurement that says it is an independent site rather than one
rule reached three ways.

---

## SA-PY-51 — the 403 code slot has twelve spellings the corpus defines nowhere, and no row to put them in

**Status:** 🟡 **Open — routed to arch as a census. No local invention; the twelve are
ledgered at their current counts and left alone.**

**Where:** `ENTITY-CORE-PROTOCOL` §3.3's 403 row, against the owning extension tables.

### What was measured

Every §3.3 slot census this repo has run was triggered by something external naming a status
— 501 (0.8.2.7), 500 (0.8.2.8), 404 and 400 (`entity-core-go` probe families). **Nothing has
ever named 403.** Asking §3.3's own question of it — *which codes does this peer emit at this
status, and does the corpus define them?* — found **thirteen** spellings absent from both
corpora, across eight handlers.

One was a synonym and is swept (see below). The other twelve name **conditions**:

| code | × | owing |
|---|---|---|
| `no_identity` | 5 | COMPUTE — the impure-op signer check |
| `delegate_excluded` | 2 | ROLE |
| `builtin_override_prohibited` | 1 | core §6.2 |
| `identity_verification_failed` | 1 | IDENTITY |
| `quorum_publish_validation_failed` | 1 | IDENTITY |
| `quorum_update_validation_failed` | 1 | IDENTITY |
| `stale_request` | 1 | REGISTRY §6a.9 |
| `replay_detected` | 1 | REGISTRY §6a.9 |
| `registration_disabled` | 1 | REGISTRY |
| `invalid_snapshot` | 1 | REVISION (also a status smell — reads as a 400) |
| `delegation_authority_insufficient` | 1 | ROLE |
| `token_expired` | 1 | SUBSCRIPTION |

### What we did NOT do

Sweep them. §3.3's remedy for a *specific but undeclared* code is a row in the owning
extension's table — the disposition arch gave the held 500 spellings under §3a — and
inventing a per-token answer locally is where `bad_request` came from. They are ledgered
monotone in both directions (`tests/integration/test_undeclared_403_code_census.py`) so the
count cannot drift while the question is open.

### What we DID sweep, and why it is the other case

`403 forbidden`, ten sites in `tree.py` and `revision.py`, every one carrying *"Capability
doesn't grant {op} on {path}"* — **§5.2a's authz condition verbatim**. `EXTENSION-TREE` §8
and Appendix A spell that answer `capability_denied`; `EXTENSION-REVISION` §8 likewise; and
`forbidden` occurs three times in the whole corpus, all prose. §3.3 (0.8.2.4) forbids minting
a synonym for a row that has a code.

**It is ours alone, and the first version of this paragraph said it was not** — recorded
because the error is the entry's most useful half. A `grep -c '"forbidden"'` reported go 1 /
rust 4 and that reads as a cohort spelling; **walking the sites** shows go's single hit is a
test fixture (`ext/content/sequencer_test.go`, a `denyingDispatcher` stub) and rust's four are
two prose comments, one comment and one test fixture
(`extensions/content/tests/closure_integration.rs`). **Neither sibling emits it in
production.** That is AP-21's own law — *a count of the token is not a census of the slot* —
arriving inside a census written to apply it, and in the flattering direction: "everyone does
this" would have converted a local defect into a cohort convergence question and left it
open.

Worth routing anyway, smaller: **both siblings have a test fixture asserting a code the
corpus does not define.** A fixture that mints a non-conformant code is the *"our constant
against our constant"* shape one layer out — it cannot fail, and it teaches the next reader
that the spelling is available.

### What upstream could rule

For the twelve: a row each in the owning table, or the default. For the class: the 403 slot
has never had a probe family, and `capability_denied` is the one code in it a cross-impl
check would notice — **a status whose refusals are all "expected" is where an undeclared code
lives longest**, because every row that reads it is asserting the status.

---

## SA-PY-50 — §5.2's `effective_targets` returns canonical paths, and no seat implements that

**Status:** 🟡 **Open — routed. Two of three seats depart from the pseudocode identically,
independently, and for a reason the corpus itself supplies.**

**Where:** `ENTITY-CORE-PROTOCOL` §5.2's `effective_targets` pseudocode against §6.13 and
§5.4.

### The disagreement

§5.2's pseudocode canonicalizes each target and appends **the canonical form**:

```
ct = canonicalize(target, local_peer_id)
if is_covered_by(ct, caller_exclude, local_peer_id): continue
out.append(ct)
```

§6.13 then derives the register/unregister pattern from `effective_targets(...)[0]` and its
own worked example is `resource: {targets: ["system/handler/local/files"]}` — a
**peer-relative** target, against a handler whose stated derivation is the `system/handler/`
prefix. Under the pseudocode's return the value is `/{peer}/system/handler/local/files` and
that derivation does not fire.

### What both ground-up seats did

Return the **raw** survivor, decide the skip on canonical forms. `entity-core-go`
(`core/capability/check.go`, `EffectiveTargets`) says so in a comment — *"the RAW survivor is
returned so a handler retains its existing path semantics… canonicalizing the return would
double-qualify a bare target through the non-idempotent QualifyPath"* — and this repo reached
the same shape for the same reason (`normalize_uri`). **Neither seat implements the literal
`[MUST]`, and the departure is invisible to every check** because the security property is
unaffected: the skip is decided canonically, so both layers agree on *which* targets survive,
and the canonical form of the raw survivor is a member of the canonical effective set —
`subject ⊆ effective_targets` holds either way.

### What upstream could rule

Say which. Either the return is the raw survivor (and §5.2's pseudocode says so), or it is
canonical (and §6.13's example and derivation are restated in canonical form). It is a
one-line difference that nothing can currently detect, which is exactly the shape that
becomes a cross-impl divergence the first time a third seat reads the pseudocode literally —
and a seat that does will pass every vector in the F68 set.

---

## SA-PY-49 — `msp_2of3_verifier_signed_ALLOW` cannot answer the question it was prescribed for

**Status:** 🟡 **Open — routed as a check-set refinement. No local defect claimed.**

**Where:** arch `ROUTING-2026-09-10-d` §3 / the `GUIDE-CONFORMANCE` §7a.1 multi-sig note,
against `ENTITY-CORE-PROTOCOL` §1.4.

### The concern, which is correct

*"If your chain walk refuses every multi-sig root a layer earlier, your `E3` says nothing
about §1.4 — the peer is not applying the rule, it cannot verify the credential form at
all."* **True at this seat**, and this repo filed the same thing against itself on
2026-09-10 (`AGENTS.md`, *"a rule can be CORRECT and UNREACHABLE"*): the outbound gate
`_presented_credential_relaxes_peers` passes no `find_signature_by_signer`, so the chain walk
refuses every multi-signature root one layer before §1.4's root-granter rule is consulted.

### Why the prescribed diagnostic cannot detect it

`msp_2of3_verifier_signed_ALLOW` **PASSES at py**, and passing it says nothing about the
concern. Measured: `verify_capability_chain` accepts a 2-of-3 root with the verifier among
the signers (`tests/unit/test_multisig.py::test_vector2_2of3_local_signed`, green), and the
**inbound** authentication path wires the finder in (`protocol/auth.py`, `find_signature_by_
signer` passed to `verify_capability_chain`). The blindness is not "this peer cannot verify
multi-sig"; it is **one call site out of two that does not pass the finder** — and the ALLOW
row runs on the other one.

This is the §2.4b critique one axis over, and arch made it in the same packet: *"the control
is single-signature; it establishes the credential family is valid, never that the peer can
verify a multi-signature root."* A peer-wide ALLOW row establishes the peer can verify a
multi-signature root, never that **the gate under test** consults one. Both controls prove a
capability of the peer; neither proves reachability at the site.

### What we did

Nothing to build — the reachability row already exists
(`TestTheMultiGranterRootIsFailClosed::test_the_rule_is_unreachable_today_and_this_is_why`),
asserts the mechanism (the gate's source carries no `find_signature_by_signer`), and goes RED
the day a seat wires one in.

### What upstream could rule

**Make the check-set requirement a REACHABILITY assertion rather than a capability one.**
For any rule whose enforcement site can be short-circuited by an earlier refusal, the set
owes a row asserting *the rule's site is reached on the input the rule decides* — not a row
elsewhere in the peer showing the input form is supported. A capability row is satisfiable by
a peer in which the rule is inert, which is the state this note exists to detect.

---

## SA-PY-48 — §7a.1a's normalization is stated for the authorization status, and a §1.4 outbound refusal is not always one

**Status:** 🟡 **Open — routed. Local behaviour PINNED at today's answer, not settled.**

**Where:** `GUIDE-CONFORMANCE` §7a.1a (folded 2026-09-10, arch `ROUTING-2026-09-10-d` §1)
against `ENTITY-CORE-PROTOCOL` §1.4 and §3.3.

### The rule as folded

*"A handler that wraps every unsuccessful sub-dispatch in one generic failure launders an
authorization verdict into a transport fault… A §1.4 outbound refusal is an authorization
DENY whichever dimension raised it → `capability_denied`."* Implemented here at `f2bb3f1`:
`_relay_outbound_refusal` relays `403` from both arms of `system/validate/dispatch-outbound`.

### The gap

The fold's reasoning is *"regardless of which pipeline layer detected the rejection"* — a
statement about **layers** — and its remedy is keyed on **one status**. Those are not the
same set at this seat. `PD-1h` moved the foreign-namespace refusal from §5.2 authorization
(403) to §1.4 canonicalization (**400**), so a §1.4 outbound refusal can surface as a 400,
and the scaffold still wraps that as `502 reentry_dispatch_failed` — laundered in exactly
the way §7a.1a forbids, one status over, on the same gate, in the same function.

So the fold closes the arm it was measured on and leaves the arm the same seat created three
weeks earlier. This is the standing *"a fix that moves a refusal earlier retires the seam an
existing rule was standing on"* shape, arriving as a **ruling** rather than as a test.

### What we did

Relayed `403` only, and pinned the neighbouring arm with the filing named in the docstring.
Deliberately **not** widened: deciding which downstream statuses are verdicts and which are
transport is wire semantics, and inventing it locally is what this repo exists to catch other
people doing. A scaffold guessing that classification would also make two conformant peers
disagree on the same input for a reason no document names.

### What upstream could rule (either is implementable same-day)

1. **The relay is keyed on the LAYER, not the status** — any refusal produced by the §1.4
   outbound gate relays with its own `(status, code)`; `502` is reserved for *there was no
   route*. This matches the fold's own reasoning and needs one sentence.
2. **The relay is keyed on the status set** — enumerate which statuses relay. Then say what a
   400 from §1.4 becomes, because today it has no answer.

**Retirement condition:** arch states whether §7a.1a binds the outbound gate's whole refusal
set or only its 403 arm. Enforcement point:
`_relay_outbound_refusal`'s docstring + `TestTheNarrowGrantDiscriminator`'s `(403,
capability_denied)` pair.

---

## SA-PY-47 — §3.3's resource split has no owning table in `DOMAIN-LOCAL-FILES`, and two seats already agree on a spelling the corpus does not define

**Status:** ✅ **ruled by `EXTENSION-HOST-FILESYSTEM` §4.0, and converged** (2026-12-15, `254fde6`). The successor
to `DOMAIN-LOCAL-FILES` states the rule: every operation resolves through `effective_targets` — absent `400
path_required`, more than one `400 ambiguous_resource`, a pattern `400 malformed_resource` — and acts on `effective[0]`.
py's handler takes the strict helper in one step every operation calls; the undefined `invalid_resource` is gone, and
the row that pinned it now asserts the helper. ~~Open — routed, deliberately NOT converged locally.~~

**Found by** censusing §3.3's 400 row by the row's **input** (*an operation whose own
specification requires a resource*) after arch's 0.8.2.19 sweep generalized its scope. That
census closed nine sites in `role`/`quorum`/`attestation` and two in `system/content`; it also
reached `local/files`, and there it stops.

**The gap.** `DOMAIN-LOCAL-FILES` v1.2 requires a resource at all four operations — its
pseudocode for `read` (§4.1), `list` (§4.2), `write` (§4.3) and `delete` (§4.4) each opens
`tree_path = ctx.resource.targets[0]` — but the domain spec defines **no error table at all**,
so there is no owning-table entry for the absent case or the more-than-one case. Under §3.3's
own escape clause (*defined … in the owning domain handler's own table*) the defaults should
therefore bind: `path_required` and `ambiguous_resource`.

**What both seats emit instead:** `400 invalid_resource`, at all four sites, in
`entity-core-py` (`local_files/operations.py`) **and** `entity-core-go`
(`ext/localfiles/operations.go`). The spelling is in no §3.3 code set. And neither seat refuses
the more-than-one case at all — both take `targets[0]`.

**Why this is filed rather than fixed, and the distinction matters.** This is the SA-PY-24
shape: converging unilaterally would make our peer refuse where its sibling accepts, and
manufacture a cross-impl divergence out of a **corpus gap** — which is the error this repo
exists to find in other people's stacks. We match go byte for byte here **on purpose**, and per
the standing rule that must be *said* rather than recorded as convergence: this is two seats not
making the surface worse while a ruling is pending. It is **cohort-consistent, not conformant**,
and the agreement is evidence about two implementations rather than about the text.

**The ask, in one clause:** does §3.3's resource split bind a **domain** spec that requires a
resource and defines no error table? If yes, `DOMAIN-LOCAL-FILES` owes the two rows and both
seats owe a sweep. If a domain spec is out of §3.3's scope, say so — `invalid_resource` then
needs to be *defined* somewhere, because at the moment it is minted.

**Pinned, not left to prose:** `test_path_required_is_raised_by_the_handler.py::
TestLocalFilesIsNotInTheSetAndThisIsWhy` asserts today's answer with the filing named in the
message, so a later seat "completing the census" changes it deliberately rather than by
tidiness.

---

## SA-PY-46 — autonomous origination is IN scope per D4, and our extension pathway exempts the whole class by minting itself `peers: ["*"]`

**Status:** 🔴 **Open — measured defect in OUR tree, disclosed rather than fixed in the same
pass.** Not a spec gap: §1.4 (0.8.2.19) rules it plainly. Logged here because the fix is a
design change to a shared pathway, it is the item `entity-core-go` deliberately scoped to its
own session, and landing our own answer to *"which grant does a delivery engine spend"* ahead
of the cohort is how a divergence gets manufactured out of a ruling everyone agrees with.

**The rule.** §1.4, *What the check binds is decided by AUTHORITY PROVENANCE, not by timing
`[MUST]`*: *"a delivery engine running unattended looks like a peer acting as itself, and it is
not: an engine delivering under a credential the recipient minted is a handler spending its
grant — Dimensions 1-3 gate on that grant, and the recipient-minted credential relaxes
Dimension 4 to that recipient. **A peer MUST NOT exempt the class on the ground that no caller
was on the stack.**"* And: *"Where a delivery credential is already required to root at the
recipient — `EXTENSION-SUBSCRIPTION` §1.2's `deliver_token` — that requirement is exactly what
makes it presented authority here."*

**What we do, measured.** `Peer.build`'s `extension_execute` (`peer/peer.py`) is the pathway
every autonomous origination uses — subscription notification delivery, continuation advance,
timer poke, network retry re-arm. It hands `_dispatch_local_execute` a **self-minted
`create_full_access_grant()`** as the `caller_capability`. Both of that grant's entries carry
`peers: {include: ["*"]}` — measured, `grant_allows_peer(entry, <any foreign peer>, local)` is
`True` for both.

So the class is not *exempted by a carve-out*; it is exempted **by the value of the grant it
spends**, which is worse in exactly one way: the outbound gate runs, reads a grant, and passes.
There is no branch to find, nothing reads as skipped, and the §1.4 enforcement point we landed
this session is fully armed and measuring a wildcard. `grant.py`'s own docstring already quotes
the spec calling `peers: ["*"]` *"specifically wrong … the one direction that must not be
widened"* — for a different site, and the delivery pathway kept it.

**Note what this is NOT.** It is not go's defect. `entity-core-go` mints its `deliver_token`
**B-rooted** (rooted at the delivering peer) against `EXTENSION-SUBSCRIPTION` §1.2's A-rooted
`[MUST]`. Ours is caller-supplied by the subscriber and chain-validated against the subscriber's
identity (`subscription.py`, *"otherwise an actor could embed someone else's deliver_token"*), so
the token's **rooting** looks conformant here. The divergence go flagged for us is the wildcard,
and it is a different defect at the same seam — **the same wire symptom (Dimension 4 unenforced
on delivery) reached from opposite ends.** Three seats, three different mechanisms, one class:
go bypasses, rust is `PeerRoot`-exempt, we mint a wildcard.

**The design question, which is why this is filed and not fixed.** §1.4 says Dimensions 1-3
gate on *the handler's grant*. `extension_execute` is **one pathway serving four extensions**,
so *"the handler's grant"* is four different grants, and the pathway currently holds none of
them — it holds a peer-level system grant. Deciding what each extension's delivery grant is, and
threading the persisted `deliver_token` in as `dispatch_capability_entity`, is the work; picking
an answer unilaterally is what the *"do not invent"* rule forbids while two sibling seats are
about to answer the same question. **What is NOT in doubt and is stated as our position:** the
wildcard is wrong under any of the candidate answers, so this is a defect regardless of how the
grant question rules.

**Pinned, not left to prose.** `tests/integration/test_autonomous_origination_dimension_4.py`
asserts today's behaviour with the retirement condition in each assertion message, so the rows
**fail when the fix lands** — the SA-PY-29 shape. Nothing here is a `xfail`: an `xfail` would
flip to XPASS on the day the pathway changes for an unrelated reason and read as the claim
confirming.

**Routed to** `entity-core-go` in the 0.8.2.19 reply, with the measurement, so their three-way
board records py's mechanism rather than assuming it is theirs.

### Update 2026-09-10 — the design question is RULED, and the fix is PHASE 2, measured

**The question this entry was filed on has been answered.** Arch's
`ROUTING-2026-09-10-b` §3: *"which grant does a delivery engine spend — already ruled at
0.8.2.19 §1.4: **Dimensions 1-3 on the subscription handler's own grant; Dimension 4 relaxed by
the recipient-minted token.**"* So the hold above is retired on its own terms: we were waiting
for the cohort to answer, and it answered.

**But the ruling has two halves and only the second one supplies Dimension 4.** Arch's per-seat
worklist puts py's half — *"stop minting `peers:["*"]`"* — in the **Phase 1** column, under the
heading *"Phase 1 is independently correct and breaks nothing."* **At this seat that is false,
and it is measured rather than argued.** With `extension_execute` switched from
`create_full_access_grant()` to a peers-omitted handler-shaped grant, the cross-peer subscription
suite fails:

```
403 Outbound sub-dispatch refused: the executing handler's grant does not authorize
receive on system/inbox/http-xpeer-… in peer 2KJHcQ…'s namespace
(§1.4 PD-2, §5.2 Dimension 4 (peers), or 1-2)
```

`extension_execute` passes **no** `dispatch_capability_entity`, so there is nothing on that path
that can relax Dimension 4. Supplying it means **presenting** the persisted `deliver_token` on
the outbound delivery — which is arch's **Phase 2** (*"present-and-gate"*), and arch's own
sequencing says *"no seat presents before all three mint."* So py's cell as written is a Phase 2
change filed under Phase 1, and landing it in Phase 1 order refuses every cross-peer delivery.

**Position:** the wildcard is still wrong, we still own it, and it is **not landable until Phase
2** — narrowing the grant and presenting the token are one change, not two. Stated as a finding
about the *sequencing* of arch's table, not as a request for relief.

**Phase 1 IS landed** (`b3bcff7`): `mint_deliver_token` produces the §1.2 shape — A-rooted,
`grantee` = the delivering engine — and refuses the inert self-grant at the mint. Two premise
corrections went back with it: py had **no production mint site at all** (the only mint-shaped
surface, `create_inbox_token`, had zero callers and sat in tier 1 where the SDK cannot reach
it), and every fixture in this repo minted the **self-grant** shape that arch's table attributes
to rust.

**Retirement condition:** all three seats minting conformantly → Phase 2 opens → `peers: ["*"]`
goes, `extension_execute` spends the originating handler's grant, and the `deliver_token` is
threaded in as `dispatch_capability_entity`. `test_autonomous_origination_dimension_4.py` fails
on that day, which is the point of it.

---

## SA-PY-45 — WITHDRAWN: there is no third authority case; our reading of §1.4's granter was wrong

**Status:** ⛔ **WITHDRAWN by us, same session, before routing.** Kept rather than deleted
because the withdrawal is the useful part: *a filing is a claim, and this one was a claim about
the corpus that a trace refuted.* ·

### What it claimed, and why it was wrong

It claimed `EXTENSION-CONTINUATION` §4.2 case 3 was a **third** authority case §1.4 has no arm
for, and that PD-2 as written refuses every cross-peer continuation advance in the cohort. The
second half was true and measured. **The first half was our own defect wearing a spec
conflict's clothes.**

§1.4 says *"the capability's `granter` resolves to the target peer's identity"*. We read that as
the **leaf's** granter and implemented it. Reading `entity-core-go`'s `rexec_setup` — which is
what the failing check drives — shows the shipped shape is:

```
B (target) grants the installer   ->   the installer grants A (us)
```

`CreateChainedCapGrantedTo(b.CapEntity(), …, a.RemotePeerIdentityHash())`: the leaf's granter is
the **installer**, and only the **root** is the target. So the credential *is* presented
authority, and what refused it was our leaf reading — not a gap in §1.4.

Once the granter requirement is read as **rooted at the target** (which
`verify_capability_chain` already enforces when run in the target's frame), the case lands
squarely in the presented arm and the hold this SA proposed has nothing to cover. **It was
removed with the reading that made it necessary** — a carve-out that stops matching anything is
cover for nothing while reading as a live exception.

### The two things worth keeping

**The root reading is the safe one, not a concession.** §5.5's attenuation walk binds every
link, so a leaf can only carry what the target granted the installer. The target decided what
could be sub-delegated, at mint time. A leaf-granter check adds nothing and subtracts a shipped
conformant flow.

**How close this came to being routed as a spec conflict.** The filing was written, the hold was
implemented, tested and committed, and the argument was good enough to survive its own review —
*because the measurement it rested on was real*. What broke it was reading the sibling's check
source instead of reasoning further about our own. `A source reading gives you the site; only a
trace gives you the extent` — here the trace was of **someone else's fixture**, and it is the
thing that separated "the spec has a gap" from "we have a bug".

**The 3-way question this leaves for arch is smaller but still real**, and is folded into
SA-PY-42(c): §1.4's granter sentence admits both readings, and the leaf reading is the one a
careful implementer reaches first. One clause — *"the chain's root granter"* — closes it. go and
rust will each pick one when they land the check.

<details><summary>Original filing, for the record</summary>

**Status (as filed):** open — **fold blocker**. **Dimension 4 HELD** for the one shape. ·
**Found while:** landing PD-2 and running the cohort validator — `convergence.rexec_delivered`
went FAIL on the first run after the check landed. ·
**Spec:** `ENTITY-CORE-PROTOCOL` **0.8.2.17** §1.4 (*"The enforcement point, and the authority it
runs against"*); §5.2 Dimension 4 and its absent-field default; `EXTENSION-CONTINUATION` §4.2
case 3 and §4.3.

### The conflict, in three sentences

§1.4 defines two authorities a sub-dispatch can spend. **Ambient** — *"the sub-dispatch presents
no capability of its own and proceeds on the executing handler's grant"*. **Presented** — *"a
distinct credential minted **by the target peer**, naming **this peer** as `grantee`"*.

`EXTENSION-CONTINUATION` §4.2 case 3 ships a **third**: a cross-peer continuation advance is
authorized by a scoped `dispatch_capability` **authored by the host peer**, supplied at *install*
time by the installer and carried in the dispatched envelope's `included` per §4.3.

It is not ambient — a capability of its own is presented, and it is passed as the authority. It is
not target-minted, so the presented arm refuses it. **Both arms therefore decline it, and the
ambient arm's refusal is total**: that capability carries no `peers` scope, §5.2's absent-field
default is `{include: [local_peer_id]}`, and the dispatch is by definition at a foreign peer.

### This is measured, not predicted

First cohort-validator run after landing PD-2, against a py peer:

```
PASS convergence.rexec_setup        REMOTE §2
PASS convergence.rexec_trigger      REMOTE §2
FAIL convergence.rexec_delivered    REMOTE §3
    no delivery at result inbox after 6s (cont_inbox=0 entries)
```

The two local steps pass; the step that crosses the peer boundary does not. **18 further
`convergence` checks declare `rexec` a prerequisite and skip behind it.**

Note the shape of the evidence: our own suite was **4359 green** across the same change, because
every continuation cross-peer test in it drives a stub dispatcher — the standing *"a test that
substitutes the dispatcher cannot be evidence about the dispatcher"* hazard, hit again at the
same seam it was ratified on.

### Why we did not resolve it locally, in either direction

**We cannot mint around it.** The capability is `params.get("dispatch_capability")` — the
*installer's*, resolved from the content store at advance time. Authoring a `peers` scope into
someone else's credential is forging it.

**Refusing partitions the cohort.** go and rust had not built the outbound check when this was
written, so their peers still deliver. Taking py red on a shipped, ruled extension behaviour out
of a gap between two documents is the trade SA-PY-24 and SA-PY-29 both declined.

**Silently dropping Dimension 4 is worse than either** — a dimension that stops binding with no
record is how an enforcement point dies.

### What we did

Dimension 4 is **held** for exactly one shape: an explicitly-supplied
`dispatch_capability_entity` whose `granter` resolves to **this** peer. Dimensions 1-3 bind
normally. The negative arm is untouched — a sub-dispatch presenting nothing never reaches the
hold, and `entity-core-go`'s `dispatch_outbound_ambient_refused` passes against this peer.

`Peer._authorize_outbound_sub_dispatch` carries the reasoning;
`test_outbound_sub_dispatch_authorization_pd2.py::TestTheThirdCase` carries three rows — the hold
(which **fails when the SA is ruled either way**), a teeth row proving Dimensions 1-3 still bind
(scoped to `put`, driving `get` → 403), and a row proving the hold does not reach a
third-party-authored capability.

### What upstream could rule

1. **§4.2 case 3's `dispatch_capability` MUST carry a `peers` scope naming the target.** Cleanest
   — Dimension 4 then binds with nothing held, and the scope is minted by the party that already
   chose the target. Cost: every installer re-mints, and a stored continuation installed before
   the ruling stops advancing. Wants a migration sentence.
2. **§1.4 gains a third arm.** A locally-authored, explicitly-supplied dispatch credential is its
   own authority class, and the confused-deputy question it answers was already answered **at
   install time** — the installer's own authority was checked when the continuation was stored,
   and the target was fixed then, by them, not by a later caller. **This is the argument we find
   strongest**, and it is not special pleading for continuations: it generalizes to any credential
   whose target was bound at authorization time rather than chosen at dispatch time.
3. **Rule that §4.2 case 3 is ambient after all**, and say what its absent `peers` defaults to.

We would adopt any of the three same-day. What we would most like is for **(2)'s question to be
answered explicitly even if the answer is (1)**, because *"which authority is this?"* is now a
question with three answers in the corpus and two in the section that enumerates them.

### The cohort question that goes with it

**go and rust: you will hit this the moment you land the outbound check**, and `rexec_delivered`
is the check that will tell you. It is worth all three of us landing PD-2 before anyone rules,
because the third case is invisible from the text — both of us read §1.4's two arms as exhaustive
until a two-peer check said otherwise.

</details>

---

## SA-PY-44 — §6.3's `system/tree` examples all carry a `resource`, and no sentence says one is required

**Status:** open — filed with the 0.8.2.17 `path_required` audit. **No local change**; today's
behaviour is pinned so a ruling arriving is a visible change. ·
**Found while:** censusing the §3.3 `path_required` slot **by the row's input** after 0.8.2.17
moved the raising site into the handler. ·
**Spec:** `ENTITY-CORE-PROTOCOL` §6.3 (System Tree Handler), §3.2 path-as-resource, §3.3's
`path_required` row, §9.5a `CORE-TREE-PATH-FLEX-1`.

### The gap

0.8.2.17 says `path_required` is raised by the handler for **an operation whose own
specification requires a `resource`**. That makes each operation's own spec the authority, so
the audit is a census: for every operation, does its spec require one?

For most of the surface the answer is written down — `EXTENSION-CONTENT` §6.2/§6.3,
`EXTENSION-ATTESTATION` §6, `EXTENSION-QUORUM` §6 and core §6.2 (`register`/`unregister`) all
say so in a sentence, several of them as an explicit `MUST return 400 path_required`.

**§6.3 does not.** Every worked example in it carries `resource: {targets: [...]}`, and no
sentence requires one. Meanwhile §9.5a's `CORE-TREE-PATH-FLEX-1` speaks of *"caller-supplied
paths"*, which reads as sanctioning `params.data.path` as a path source.

### Why we did not decide it locally

`system/tree:get`/`:put` is the widest-blast-radius operation in the protocol. Requiring a
resource would refuse requests every other peer accepts, and *inventing a wire semantic out of a
gap is the error this repo exists to find in other people's stacks* — the same trade SA-PY-24
declined. Adding it "to be safe" is the direction that partitions the cohort.

This peer therefore still takes the path from `ctx.resource_targets[0]` when present and falls
back to `params.data.path` when absent, and
`test_path_required_is_raised_by_the_handler.py::TestTreeIsDeliberatelyOutOfTheSet` pins that,
with the retirement condition in the assertion message.

### What upstream could rule

1. **§6.3 requires a resource** — then both tree ops join the `path_required` set, and the
   ruling needs to say what happens to `params.data.path` (ignored? a 400?). This is a
   behaviour change at every seat and wants a cohort measurement first.
2. **§6.3 does not require one, and says so** — one sentence, and the census stops being
   ambiguous. `CORE-TREE-PATH-FLEX-1`'s *"caller-supplied paths"* already leans this way.

We have no stake in which. **(2) is what the corpus currently implies and we would adopt it as
a no-op.** What we would like either way is the sentence, because *a requirement stated only by
example is one three seats will read three ways* — and the two of us who read it the same way
would never find out.

### The cohort question worth asking with it

go and rust: does your tree handler accept `params.data.path` with no resource? If all three
accept, (2) is ratifying what the cohort does. If one refuses, that is a live divergence on the
most-dispatched operation there is, and nothing in the conformance corpus would surface it —
every vector we have carries a resource, because every example does.

---

## SA-PY-43 — `attestation:supersede`/`:revoke` satisfy their resource MUST by delegation, so the check runs after their own validation

**Status:** open — filed with the 0.8.2.17 `path_required` audit. **No local change**; the
ordering is pinned at today's answer. ·
**Spec:** `EXTENSION-ATTESTATION` §6 (*"Calling `system/attestation:create` (or `:supersede` /
`:revoke`) without a resource MUST return 400 `path_required`"*), `ENTITY-CORE-PROTOCOL` §3.3.

### The gap

`:supersede` and `:revoke` are convenience wrappers that build an attestation and delegate to
`:create`, which is where the resource check lives. So the MUST is satisfied — for a request
whose *only* fault is the missing resource.

An input faulty in **two** ways answers the other fault. `:supersede` with no resource and no
`previous_hash` answers `400 invalid_params`; with a `previous_hash` that resolves to nothing it
answers `404 previous_not_found`. Both are defensible and neither is written down.

### Why this is a spec question rather than a local one

This is the shape `EXTENSION-TREE` Appendix A's two `put` rows had (SA-PY-41's sibling finding):
a table that is **individually satisfiable and jointly ambiguous**, whose discriminating input is
the one no row-scoped author writes, because it belongs to two rows at once. There the answer was
a ruled order. Here there is not yet a question on the board.

Reordering on our own authority would make this peer refuse in an order two conformant siblings
do not, on an extension whose error table is otherwise fully pinned — manufacturing a divergence
out of an unstated ordering.

### What upstream could rule

Either order, stated. Our weak lean is **resource first**: it is the cheapest check, it needs no
store lookup, and *supply a resource* is actionable without the caller having to fix anything
else first. But the opposite (validate what you were given, then check how it is addressed) is
equally coherent, and the value is in the sentence, not in which way it goes.

---

## SA-PY-42 — PD-2's presented-authority arm leaves two values undefined that an implementation must supply

**Status:** open — filed on landing 0.8.2.17. **Both calls are implemented**, fail-closed, and
each is pinned by a row that fails if the ruling goes the other way. ·
**Found while:** building §1.4's outbound sub-dispatch check (PD-2). ·
**Spec:** `ENTITY-CORE-PROTOCOL` **0.8.2.17** §1.4 *"The enforcement point, and the authority it
runs against"*; §5.2 `check_permission` / Dimension 4; §5.5 root-authority rule.

### The gap

§1.4 requires `check_permission` to run **before a locally-originated sub-dispatch leaves the
peer**, *"with all four dimensions applied"*. `check_permission(execute, capability,
handler_pattern, local_peer_id)` takes two values that an **outbound** call site cannot get the
way the local one does.

**(a) Which `handler_pattern`?** On the local arm it is the *resolved* pattern from the §6.6 tree
walk. A remote peer's handler table is not resolvable from here — that is the whole point of the
dispatch being outbound — so there is nothing to resolve and the spec does not say what to
substitute.

**(b) In whose frame is the presented capability evaluated?** §5.2's Dimension 4 default for an
absent `peers` field is `{include: [local_peer_id]}`. A target-minted credential normally carries
no `peers` field at all. Evaluated in the **dispatcher's** frame that default is `{include: [us]}`
tested against a target of `them`, so **the presented arm would refuse every credential it exists
to accept** — including the one `t1_2_concurrent_reentry` drives. The arm is unimplementable
under the reading that comes first.

**(c) Leaf granter or chain root?** §1.4 says *"the capability's `granter` resolves to the target
peer's identity"*. Read as **the leaf's own granter**, a capability the target *delegated* through
a third party is not presented authority. Read as **the chain's root**, it is.

**We took the leaf reading, shipped it, and it was wrong — measured, not argued.** It is the
reading a careful implementer reaches first, and it refuses the shape the cohort has shipped all
along: `EXTENSION-CONTINUATION` §4.2 case 3's cross-peer dispatch capability is minted
`B (target) -> installer -> us`, so its **leaf** granter is the installer and only its **root** is
the target. Under the leaf reading, every cross-peer continuation advance in the cohort is
refused. Measured as `convergence.rexec_delivered` FAIL against a live two-peer harness, which
additionally skipped the ~20 checks declaring it a prerequisite (pass 1 total `1637 -> 1617`), and
confirmed by a control run with the check disabled (`PASS`, `convergence` 30/30).

**Now implemented as the root reading**, which `verify_capability_chain` already enforces when run
in the target's frame. It is also the safe one: §5.5's attenuation walk binds every link, so a leaf
can only carry what the target granted the installer. *(This retires SA-PY-45, which we filed and
withdrew in the same session on the strength of the trace — see that entry; the withdrawal is
recorded because the filing was persuasive and wrong.)*

**What we still want ruled:** one clause. *"the chain's root granter"* in §1.4 closes it. **go and
rust have not landed the outbound check yet and will each reach this fork independently** — the
leaf reading is the one that reads naturally from the sentence, so the likely outcome without a
clause is that at least one seat ships it and discovers it exactly as we did.

### What we did

Fail-closed on all three, each with the reasoning at the call site
(`Peer._authorize_outbound_sub_dispatch`, `Peer._presented_authority`):

1. **`handler_pattern` = the peer-relative path the uri names** (`extract_handler_path`). It is
   the only value available locally; it is what a grant author writes into a `handlers` scope;
   and it errs toward **refusal** — a grant naming exactly `system/tree` covers a uri naming
   exactly that handler, while a deeper path needs a `/*` scope.
2. **The presented capability is evaluated in the TARGET's frame** (`local_peer_id =
   target_peer`), which is the same frame the chain is verified in and the same answer the
   credential gets when it arrives at the target and is checked there. This is §1.4's own
   reasoning restated as a frame: the question the arm asks is *would the target authorize
   this?*, and the target answered by minting it.
3. **`granter` is the leaf's own granter.**

Rows: `tests/integration/test_outbound_sub_dispatch_authorization_pd2.py` —
`TestThePresentedArm::test_a_capability_the_target_DELEGATED_is_not_presented_authority` is (3)
and is the row that changes if arch rules the other way; the frame call (2) is what
`test_a_target_minted_capability_authorizes_what_the_grant_refuses` measures, and reverting it
turns that row **and** the §7a reentry probe red.

### What upstream could rule

- **(a)** name the substitute explicitly. A sentence in §1.4 is enough. Our reading is the
  conservative one but three seats picking three substitutes is a silent ALLOW divergence, and it
  is invisible to any probe: an over-permissive substitute passes every check anyone writes,
  because a check that dispatches successfully cannot tell you the grant was read too loosely.
- **(b)** say the presented arm evaluates in the target's frame — or, if not, say what the
  absent-`peers` default means for a credential minted by a peer other than the evaluator.
  **Something has to give here; the arm does not work otherwise**, so this is less a preference
  than a gap that every seat will close the same way and none will write down.
- **(c)** leaf-granter or chain-root — **and this one is no longer a preference**: the leaf
  reading is measurably wrong against the shipped corpus, so what is wanted is the clause that
  stops the next seat implementing it.

### The cohort question worth asking with it

**Neither go nor rust had built the outbound check when this was written** (go's `local.go`
returns at `RemoteExecute` with no check in front of it, read at their HEAD), so all three seats
are about to make these three choices independently, from a text that does not contain them.
That is the cheapest possible moment to rule: nobody has shipped a divergence yet.

---

## SA-PY-41 — `EXTENSION-TREE` Appendix A row 1 tabulates *"does not decode"* and no document defines the predicate

**Status:** ✅ **RULED and CLOSED 2026-09-06** — `ENTITY-CORE-PROTOCOL` **0.8.2.11** §6.3 ·
`EXTENSION-TREE` **v4.5** Appendix A · `SDK-OPERATIONS` §3.2 · `ENTITY-NATIVE-TYPE-SYSTEM` §2.8.
Adopted here; see *"How it was ruled"* below. Filed and ruled inside one day. ·
**Found while:** fixing the row-1 defect `entity-core-go` drove and measured
(`tree_put_error_codes.go`, report `2026-09-05-b`), then walking the row as a **predicate**
rather than as the one input their probe seeds. ·
**Spec:** `EXTENSION-TREE` **Appendix A** `put`/`set` rows (v4.4); V7 §3.3's 400 default; V7 §1.8 /
v7.69 §4.5a (authored `content_hash`) ·
**Read at:** arch `HEAD` (EXTENSION-TREE v4.4) · go `core/tree/handler.go` + `core/entity/entity.go`
+ `core/hash/hash.go` · rust `core/tree/src/lib.rs` (`decode_entity_from_cbor`) ·
**every go column below is DRIVEN against a live `entity-core-go` peer at `69ec9e2`**
(`tests/interop/test_go_peer_tree_put_decode_predicate.py`, 6/6), not read — *a source reading
gives you the site; only a trace gives you the extent*, and a claim about a sibling's behaviour
routed on a source read is what that law forbids. The reading and the trace agreed here, which is
worth stating because it usually does not.

### The gap

v4.4 gave `put` its first error rows and row 1 reads:

> The submitted entity does not decode. The generic structurally-invalid case.

**Nothing in the corpus says what decoding is.** In Go and Rust it is a language event — a typed
decode into `Entity { type: string, data, content_hash }` — so each seat's *type system* answers
the question, and the two type systems answer it differently. In Python `cbor2` returns a native
mapping and there is no event at all, which is why this seat had to write the predicate down as a
function and discovered there was nothing to write it *from*.

The result is that the three seats agree on the row's **code** and disagree on its **extension**.
Measured, first-hand, in all three trees:

| Submitted `entity` | go | rust | py (before) | py (now) |
|---|---|---|---|---|
| not a map | `400 invalid_request` | `400 invalid_request` | **`500`** | `400 invalid_request` |
| `type` absent | `400 invalid_request` | `400 invalid_request` | **`500`** | `400 invalid_request` |
| `data` absent | `400 invalid_request` | `400 invalid_request` | **`500`** | `400 invalid_request` |
| `type` not a text string | `400 invalid_request` | `400 invalid_request` | **`200` — stored** | `400 invalid_request` |
| `content_hash` unparseable | `400 invalid_request` | `400 invalid_request` | `400 hash_mismatch` | `400 invalid_request` |
| **`content_hash` absent** | **`400 hash_mismatch`** | `200` — authored | `200` — authored | `200` — authored |
| **`type` is `""`** | **`400 invalid_request`** | `200` | `200` | `200` |
| `data` is `null` | `200` | `200` | `200` | `200` |

The first five rows are ours and are fixed (see below). **The two bold rows are the filing**, and
the last row is the control that keeps the guard from over-reaching.

### Why the `content_hash`-absent row is not a curiosity

It is a live cohort break, and it breaks *our SDK against a go peer*. `EntityClient._put` sends
`{"type": …, "data": …}` with no `content_hash` — which rust names as a supported, deliberate case:

> `content_hash` absent stays supported and computes under the local format: that is an entity
> being authored here, not one being carried.

go has no such arm. A missing `content_hash` decodes to the zero `Hash`; `hash.Validate` recomputes
under format `0x00`, compares against zero, and reports `ErrHashMismatch` → `400 hash_mismatch`.

**Driven, not inferred, and at two levels.** Against a live go peer at `69ec9e2`: the bare payload
answers `400 hash_mismatch`, *and* `EntityClient.put(...)` — the real SDK over a real connection —
raises a `400`. Both rows are asserted, because a payload-shape row alone leaves open that some SDK
layer adds the hash on the way out, and reading `_put` to check would be the source read the trace
exists to replace.

**Nothing in the cohort measured it, and the reason generalizes.** Every probe on every seat builds
its entity through a constructor that computes a hash (`entity.NewEntity`, `Entity::new`,
`Entity.from_dict(...).compute_hash()`), so the absent arm is *unreachable from the harness* — the
standing *"a field with no consumer anywhere in the cohort is an unmeasured field"* shape, with a
field that is present everywhere and **omitted** nowhere a test looks. go's own row-1 vector
(`entity = 42`) cannot reach it either, because an integer has no fields at all.

There is a real question under it, which is why this is a filing and not a bug report: **is `put`
a wire-receipt path (§1.8: validate the carried hash, never recompute) or an authoring path
(§4.5a: the submitter chooses the format)?** rust's comment answers *both, decided by presence*.
go's code answers *receipt only*. The spec says neither, and the two answers are not reconcilable
by being careful.

### The `type: ""` row

go refuses it — but not as a decode failure. An empty string decodes into `type: string` perfectly
well; go reaches the refusal through `entity.Validate`'s separate emptiness check and maps that
onto row 1's code. rust's `decode_entity_from_cbor` accepts it (`v.as_text()` → `Some("")` survives
the `ok_or_else`). No sentence in the corpus requires a non-empty type.

### What we did

**Fixed the five rows where both siblings already agree, and changed nothing on the two where they
do not.** `validate_entity_structure` (`entity_core/protocol/framing.py`) is deliberately the
**intersection** of what go and rust refuse, so adopting it cannot make this seat the outlier on
any shape. The two divergent rows are pinned at today's answer with the filing named in the
assertion message, so a later seat cannot tidy one closed without a ruling
(`tests/integration/test_tree_put_error_rows_appendix_a.py::TestTheDivergencesAreRoutedNotSettled`).

Two of the fixed rows are worth naming separately because they are not what was routed:

- **`type` not a text string was a `200`.** The entity was stored and bound under an integer type
  — a value no typed peer can decode, published into the tree by the peer that accepted it. A
  status-keyed census cannot see this row, because it is not an error at all; only the drive finds
  it. This is the *code slot vs. the row's input* law (AP-21's next turn) with a **success** as the
  hiding place.
- **The ORDER between Appendix A's two 400s is the split they exist to express.** A malformed
  entity carrying a hash satisfies both row descriptions. py validated the hash first and answered
  `hash_mismatch`; both siblings decide structure first. go recorded this same finding about their
  own tree in cycle 4 (*"`Validate` checks structure before hash — flipping wholesale to
  `hash_mismatch`, as the worklist prose read, would mis-code the structural case"*), and it is
  reached here independently. **Row 1 and row 2 are ordered, and Appendix A does not say so.**

### What upstream could rule

1. **Define the predicate**, once, in the row or beside it: *an entity decodes when it is a map
   carrying a text-string `type` and a present `data`.* That is the intersection three seats
   already share and it costs one sentence.
2. **Rule the `content_hash`-absent arm** — receipt-only (go) or presence-decided (rust, py). This
   is the one with a caller-visible consequence today: a py or rust SDK cannot `put` to a go peer.
3. **Rule `type: ""`** — either it is structurally invalid (go) or it is a legal type name (rust,
   py). Either answer is fine; the current state is that one seat refuses a write the other two
   commit.
4. **State the ordering in Appendix A**: structure is decided before the hash, so a submission that
   is both malformed and mis-hashed is row 1. Without it, the two rows are individually
   satisfiable and jointly ambiguous, and every seat has to rediscover the order from the failure
   mode of getting it wrong.

### How it was ruled — all four asks, and the one that did not go either way it was posed

`ENTITY-CORE-PROTOCOL` **0.8.2.11** §6.3 · `EXTENSION-TREE` **v4.5** Appendix A ·
`SDK-OPERATIONS` §3.2 · `ENTITY-NATIVE-TYPE-SYSTEM` §2.8. Adopted here at this commit.

**The predicate was never missing.** §3.9 types `put-request.entity` as `core/entity`, and
`ENTITY-NATIVE-TYPE-SYSTEM` §8.1 declares that type with **three fields and no `optional` marker
on any of them** — so *"does not decode"* means *"is not a `core/entity`"*, and that one sentence
answers asks 1, 2 and 3 together. Six homes in the corpus carry the strong form. §2.8 — *the only
table in either repo describing what is on the wire at a `core/entity` slot*, i.e. exactly this
surface — carried `content_hash?`, and was corrected in the same fold with an added sentence
naming §8.1 as its authority. **A restatement that does not name its authority is invisible from
the authority**, which is why the fix was two edits.

**Ask 2 (the `content_hash`-absent arm) is where the filing was wrong, and instructively so.** We
posed it as *receipt path **or** authoring path — pick one*. Both exist; they are at **different
layers**, and the corpus already said where. `SDK-OPERATIONS` §3.2 is `put(path, type, data) →
hash`: an unhashed payload in, a content hash out, and **the SDK cannot return a hash it did not
compute**. That construction *is* the authoring step; the wire operation it dispatches to is a
receipt path (§1.8 item 1); the two compose exactly. §4.5a, which we cited as the authoring
authority, governs *which format an author uses* and presupposes an author — it says nothing about
whether a receiver may become one.

So the ruling is not go's answer or ours. **Every seat was non-conformant, in three different
places:** go refused correctly with the wrong code (`hash_mismatch` where an absent required field
is step 1's `invalid_request`); rust and py authored on the wire; **and both rust's and py's SDKs
stripped the hash** — rust's `build_put_params` holds a non-optional `content_hash` on the
`Entity` it is handed and drops it. At each of the two seats the lenient peer and the stripping
SDK sit **in the same tree**, so the round-trip is perfect and neither suite can see it. That is
why the filing's own table has `200 — authored` in both the rust and py columns and reads as
agreement: it was a compensating pair, twice.

**Asks 3 and 4 landed as filed.** `type: ""` is `400 invalid_request`, derived from §2.7 (*"the
name is the interop contract"*) plus 0.8.2.4's precedent that a present-but-empty `protocols` is
*"a malformed request"* — an empty interop contract is not a contract. The ordering is stated, and
better than we asked: it is a **data dependency, not a convention** — step 2's inputs are exactly
what step 1 establishes, so the order was never available to choose. §9.1's lowest-numbered-
failing-step discipline for the §4.6 ladder is the same rule one section over.

**And a row nobody asked for.** v4.5 adds a fourth `put` row — `400
unsupported_content_hash_format` for a hash that is well-formed but names a format code the peer
cannot verify — restated from §4.7 row 5 *"because `put` is one of its ingest surfaces"*. It
**corrects a row this filing got wrong**: our table above puts *"`content_hash` unparseable"*
entirely in row 1, and an unallocated format code belongs in row 4. §4.7 row 5's own note says so
(*"reachable on any frame carrying an unallocated format code"*).

### What we did on the ruling

- **SDK first, peer second** — the flag-day order arch names, because landing peer strictness
  first breaks our own round-trip mid-change. `EntityClient._put` constructs the entity and
  computes the hash; `system/tree:put` gained step 1b and **lost its authoring arm**.
- **Two in-tree submitters that are not the SDK** had to construct too, and neither is reachable
  from `entity_sdk`: compute's `store` builtin, and every test that hand-built a payload.
  `system/storage:write` is a pass-through and correctly now forwards a refusal — though a
  codeless one, which is SA-PY-34's known `ExecuteResult` gap made reachable.
- **10 of 4289 tests armed the newly-invalid form**, and one asserted it as the contract
  (`test_put_authors_a_hash_when_none_is_carried`). That is the standing *"count how many existing
  tests construct the newly-invalid form — a large number is evidence about your fixtures, not
  about the rule"* measurement, and the inverted row now carries the old docstring and why every
  clause of it was true about `Entity` and false about `put`.
- **Driven across the boundary**, which is the only place the SDK half is observable:
  `tests/interop/test_go_peer_tree_put_decode_predicate.py` against a live go peer at `b353351` —
  the row that asserted *our SDK cannot `put` to a go peer* now asserts that it **can**, and that
  the hash the go peer binds is the one we authored.

### One row still open, routed rather than absorbed — v4.5 row 4 at go

Measured at go `b353351`: a `content_hash` of `0x02‖64 bytes` (allocated ECFv1-SHA-512, outside
both peers' supported set) and one of `0x7f‖32 bytes` (unallocated) both answer **`400
invalid_request`** where v4.5 row 4 pins `unsupported_content_hash_format`. Traced, not read off
the source: `core/tree/handler.go:464-467` branches on `errors.Is(err, hash.ErrHashMismatch)` and
sends everything else from `entity.Validate()` to `invalid_request`, while `hash.Validate` →
`ComputeFormat` → `OfBytes`'s `default:` arm already returns `ErrUnsupportedContentHashFormat`.
The code go mints is reached and then flattened one frame later by a catch-all.

**This is not a defect go was told about** — `bed12bb` implements the arm their worklist named, and
row 4 landed with v4.5 after it. It is the standing *walk every row when a sibling reports N* shape
seen from the other side: the row nobody was assigned is where a seat stays non-conformant after
the cross-drive goes green. The probe asserts the **ruled** pair rather than go's current answer,
because this is ruled rather than divergent, and it therefore fails until go lands it.

---

## SA-PY-40 — the 500 slot got its enumerated set; the **400 slot** is the same shape and no seat has walked it

**Status:** 🔵 **OPEN — filed 2026-09-04.** ·
**Found while:** walking `EXTENSION-TYPE` v1.3 Appendix A row by row after the fold, against all
three trees — the *"when a sibling reports N rows, walk every row"* rule applied to a table that
had just come into existence. ·
**Spec:** V7 §3.3's 400 row and its default-code force (0.8.2.7/0.8.2.8); `EXTENSION-TYPE` v1.3
Appendix A; `EXTENSION-TREE` Appendix A; `EXTENSION-REVISION` §2.3 ·
**Read at:** core-protocol `7ac75fd` (0.8.2.8) · arch `c07f282` · go `c14a1d3` · rust `27a1dc3`

### What the fold changed, and the obligation it created without naming it

`0.8.2.8` enumerated the 500 row's specific codes and the cohort swept its 500 slot. **The 400
row works the same way** — a named default (`invalid_request`), an enumerated specific set
(`invalid_path`, `invalid_params`, `unexpected_params`, `chain_depth_exceeded`,
`signature_path_conflict`), per-extension tables, and §3.3's *"an undefined spelling is
non-conformant."* **No seat has run the 400-slot census.**

And a new table creates the obligation retroactively: a code that was merely *undeclared* while
its extension had no table becomes *undefined against an existing table* the moment one lands.
`EXTENSION-TYPE` Appendix A landed this fold.

### Measured, both directions

**`entity-core-go`'s type surface, at their `c14a1d3`** — four spellings, twelve sites, none in
Appendix A and none anywhere in either corpus:

| Code | Sites | Appendix A row that covers the condition |
|---|---|---|
| `decode_error` | `adopt.go:30`, `analysis.go:17,40`, `converge.go:24`, `reconcile.go:31`, `validate.go:26`, `constraint/handler.go:71` | row 1 → `invalid_request` |
| `invalid_entity` | `validate.go:33` | row 1 (*a required field absent — `entity`*) → `invalid_request` |
| `encode_error` | `adopt.go:59`, `converge.go:40`, `reconcile.go:65` | last row → `internal_error` |
| `invalid_strategy` | `reconcile.go:42` | **no row** — the fold answered §6a.4 by omission |

The first three were already routed: the proposal's §6a.4 says *"`decode_error` and `encode_error`
are undeclared at their statuses and there is nothing to declare them **as** — they are the
generic case … go aligns; nothing new is minted."* That is a fourth ruling in the same fold, and
go's cycle-2 pass implemented the other three. **It reads green because go's own type gate
(`op_*_roundtrip`, `op_*_missing_type_404`) drives neither a decode failure nor a bad strategy** —
the under-scoped-gate law they ratified this session, applied to the gate they wrote.

**And ours, disclosed in the same breath because it is the same defect class.** py emits `400
invalid_strategy` at two sites whose owning tables define no such row:

- `revision.py:1748` — the **`merge`** operation. `EXTENSION-REVISION` §2.3 pins `400
  invalid_strategy` at **`merge-config`**'s config-write, which is a different operation.
  (`revision.py:3725`, the config-write site, is correct and unchanged.)
- `tree.py:762` — the **tree** handler's merge. `EXTENSION-TREE` Appendix A is the owning table
  and contains **zero** occurrences of the code.

Neither sibling emits it at either site.

### What we did

**Nothing, and the reason is this fold's own precedent.** `backend_error` was in exactly this
position last cycle — a useful specific code an implementation minted for a condition its
extension owns, with no table row — and arch **defined** it rather than sweeping it
(`EXTENSION-DISCOVERY` v1.2 Appendix A, alongside a tabulated `unknown_backend` at 400). A closed
strategy enumeration is the same shape. Converging to `invalid_request` unilaterally would delete
a distinction a caller can branch on, in the one direction that is hard to undo.

**Retirement condition, written so nobody re-litigates it:** when TREE and REVISION either
tabulate a strategy-rejection row for `merge` or decline to, we take the answer in the same
session — bless it and the two sites stand; decline and both move to `invalid_request`.

### What upstream could rule

1. **Run the 400-slot census cohort-wide**, the way the 500 slot was run. It is the same command
   at each seat and it is the only way to find the rows a table's arrival made non-conformant.
2. **Tabulate or decline the strategy-rejection row** for TREE `merge` and REVISION `merge` —
   `invalid_strategy` already exists in the corpus for the sibling operation, so this is a
   scoping decision, not a new code.
3. **State the general rule once:** *a table landing makes previously-undeclared codes in that
   handler's surface undefined, and the owning seat owes a sweep in the same cycle.* The
   obligation is currently implicit, which is why three implemented rulings and a fourth
   un-implemented one shipped in the same commit.

---

## SA-PY-39 — `PROPOSAL-TYPE-OPERATION-ERROR-TAXONOMY` §3 row 2 is implemented by zero of three seats

**Status:** ✅ **RULED IN OUR SHAPE 2026-09-04, same day** — `EXTENSION-TYPE` **v1.3**
Appendix A collapses rows 1 and 2 with our argument verbatim: *"In a typed decoder there is no
seam between them — both arrive at the same site, and no implementation emits a distinct code."*
`invalid_params` is explicitly retained as a valid §3.3 code *"for surfaces that can separate the
two; this operation set is not one of them."* **py was already conformant; nothing changed here.**
The adjacent row below moved too, and it moved against `entity-core-go` — see the note at the end. ·
**Found while:** landing the §6a.3 `type_not_found` alignment `entity-core-go` routed, and
walking the rest of the proposal's table rather than only the rows their gate drives. ·
**Spec:** `PROPOSAL-TYPE-OPERATION-ERROR-TAXONOMY` §3 (DRAFT) ·
**Read at:** arch `d8ddb8a`, go `c42bbf3`, rust `f0a399b`, py `4c87a41`

### The row

§3's table splits the params class in two:

| Failure | Code | Status |
|---|---|---|
| Params undecodable as the declared request type | `invalid_request` | 400 |
| A required params field absent (`entity`; `type_a`/`type_b`) | **`invalid_params`** | 400 |

### The measurement

**No seat emits `invalid_params` anywhere in its type extension**, censused first-hand:

| Seat | 400 spellings in the type surface |
|---|---|
| `entity-core-go` (`ext/type/`) | `decode_error` ×7 · `invalid_request` ×3 · `invalid_entity` · `invalid_strategy` |
| `entity-core-rust` (`extensions/type-system/`) | `invalid_request` ×8 |
| `entity-core-py` (`type_handler.py`) | `invalid_request` ×7 |

rust's eight are the same sites the proposal's §1 cites as `bad_request` — including *"type_a
and type_b required"*, which is row 2 by name — and they moved to `invalid_request`, not to
`invalid_params`. So folding §3 as written makes **all three** seats non-conformant on row 2
on the day it lands, and the seat that produced the failure set is one of them.

### Why the row cannot be implemented as split

**Rows 1 and 2 are not separable in a typed-decode implementation.** go decodes params into a
declared request struct, so an absent required field *is* the decode failure — hence one
spelling (`decode_error`) for both rows. rust is the same shape with a different word. Only a
peer that decodes loosely and then checks fields, as this one does, can even reach a state
where the two are distinguishable — and it still spells them alike, because the distinction is
not one a caller branches on: both mean *fix your request*, neither is retryable, and neither
carries a different recovery.

The row is derived from the declared request type rather than from a failure, which is the
exact provenance §4 warns about (*"a derived failure set is a claim about what these operations
can fail on"*) and §6 item 2 applies to the operations nobody had built. §6a corrected the
premise for the *operations*; the **rows** were never re-derived against the three builds it
found.

### What we did

**Nothing.** py already answers `400 invalid_request` at all seven sites, which is rust's
answer and one of go's two. Moving to `invalid_params` would make this seat the only emitter of
a code no other peer produces, out of a DRAFT row, which is the shape this repo exists to find
rather than to add.

### What upstream could rule

1. **Collapse rows 1 and 2 into one `400 invalid_request` row** — matches rust exactly, matches
   py exactly, matches go's `invalid_request` sites, and leaves go one sweep (`decode_error` →
   `invalid_request`) that they already owe under §3.3's undefined-spelling rule.
2. **Keep the split and say which side a typed decoder falls on** — implementable, but it makes
   the code depend on the implementation's decode strategy rather than on the request, which is
   cross-impl-observable and decided by a language choice.

We would adopt (1) same-day. It is the only one of the two that a peer cannot get wrong by
being written in Go.

### The adjacent row, worth ruling in the same pass

§6a.4 asks go whether `invalid_strategy` and `invalid_entity` *"name distinct failures a caller
would branch on."* They are also **divergences nothing measures**: `reconcile` with a
`strategy` outside `{intersect, union, prefer}` answers `400 invalid_strategy` at go and `400
invalid_request` here, and go's `op_*_roundtrip` / `op_*_missing_type_404` gates drive neither.
Our position: the enum is closed and named in the result of the refusal's message, so
`invalid_request` carries everything a caller can act on — but we hold no stake, and either
answer is cheap for us. What is not cheap is leaving it unmeasured on a surface where two seats
already answer differently.

---

## SA-PY-38 — `EXTENSION-TYPE` §8.5 is occupied, so the taxonomy's target anchor resolves to the wrong rule

**Status:** ✅ **RESOLVED 2026-09-04, same day** — the fold landed the table as `EXTENSION-TYPE`
v1.3 **Appendix A**, not as §8.5, so the collision never happened and `system/type/violation`
keeps its section. Both seats' call-site citations move to Appendix A. **The retirement condition
fired as written.** · **Concurred with `entity-core-go`'s routing of the
same collision; filed here because we cite the anchor at a call site.** ·
**Found while:** citing the ruling in `type_handler.py` and checking the anchor before writing
it into a comment. · **Spec:** `PROPOSAL-TYPE-OPERATION-ERROR-TAXONOMY` (Target: *"new §8.5"*)
vs `EXTENSION-TYPE` §8.5 · **Read at:** arch `d8ddb8a`

### The collision

The proposal's header declares **Target: `specs/extensions/EXTENSION-TYPE.md` — new §8.5
(operation error codes)**. `EXTENSION-TYPE.md:1095` already reads `### 8.5 system/type/violation`,
and §8.1–§8.4 are likewise occupied by supporting type definitions. A grep of the spec for
`type_not_found`, `OP-3` or the §6a.3 rows returns nothing.

So a reader sent to *"§8.5"* today gets the violation type — a **supporting type definition** —
rather than an error-code table, and the two are not confusable enough to notice: both are
plausible things for a section named §8.5 to be.

### Why it is worth a filing rather than a note

The code comment at our refusal site has to cite something, and this is `COHORT-OPEN-ITEMS`
OP-3's first worked instance — the fold's whole point is to give the row a home so that
0.8.2.7's escape clause (*"defined for the operation in a spec code set"*) has something to
point at. **A citation to an occupied anchor is worse than a citation to a DRAFT**, because it
resolves, silently, to a rule about something else.

### What we did

Cited the **proposal** at the call site, explicitly not §8.5, with the collision named in the
comment so a later seat "tidying" the reference to the spec section does not point it at the
violation type. Same choice `entity-core-go` made at their gate. Retirement condition: the fold
lands the table at an unoccupied anchor, and both citations move to it in the same pass.

---

## SA-PY-37 — §9.1's list of "non-conformant 501 spellings" includes one an extension pins as a MUST

**Status:** ✅ **RULED IN OUR SHAPE 2026-09-04** — `0.8.2.8` qualifies §9.1's sentence exactly as
asked: the list is now scoped *"of this row"*, and **`unsupported_mode` is named as the worked
case** of a domain code that answers 501 for a different failure and is therefore not a synonym.
The test arch states is the general form of the ask — ***the failure named, never the status
shared***. Arch recorded the conflict as theirs (AP-22, a blacklist built from an implementation
census). **py held this alone against go and rust**, both of whom now move to `unsupported_mode`;
our two registry sites are unchanged and were correct throughout. ·
**Found while:** sweeping §3.3's 501 slot — **by `entity-core-go`'s validator turning red on a
change we made from the list.** · **Spec:** V7 §3.3 (0.8.2.7's default-code force and escape
clause), §9.1's dispatch conformance row; `EXTENSION-REGISTRY` §6a.9.2 ·
**Read at:** `entity-core-protocol` `221d8c3`, `entity-system-architecture` `646b82e`
**Severity:** medium — it is a **MUST against a MUST**, and the list is the artifact every seat
is currently sweeping from.

### The conflict

§9.1 (0.8.2.7): *"The code slot at 501 carries no synonym: `unknown_operation`,
`not_implemented`, `not_supported`, **`unsupported_mode`** and `not_available` are all
non-conformant spellings of this row."*

`EXTENSION-REGISTRY` §6a.9.2 pins `unsupported_mode` **twice, both `[MUST]`**:

- *"`set-issuer-policy` MUST reject `mode: "domain-control"` with **`400 unsupported_mode`**
  until the challenge format lands, rather than storing a policy it cannot enforce."*
- *"The registry MUST answer live registration **`501 unsupported_mode`** and MUST NOT fall back
  to `open`, `manual`, or an unset-style `404` … **This is a cross-impl-observable answer with
  four plausible codes, so it is pinned rather than left to converge.**"*

The second is the same status as §9.1's row, so they collide directly.

### Which we think wins, and why this is a wording defect rather than a real conflict

**§6a.9.2 wins, and 0.8.2.7's own text says so.** Ruling 2's escape clause: *"a more-specific
code is permitted only where one is DEFINED for the operation in a spec code set — §4.7,
`EXTENSION-TREE` Appendix A, or **the owning domain handler's own table**."* §6a.9.2 is the
owning domain handler's definition. So §9.1's sentence is over-broad rather than wrong in
substance: it enumerates spellings **seats were emitting** and reads as an enumeration of
spellings **the corpus leaves undefined**.

**That is arch's own AP-21 reaching its own remedy a second time.** AP-21 is *a count of the
token is not a census of the slot*; this is *a census of emissions is not a census of
definitions*. Both are positive-sounding sentences whose truth condition is a negative — *no
spec text defines this code* — so the *prove a negative* rule never fires, and the list is
persuasive precisely because it cites five measured spellings. The `unsupported_mode` row was
measured at `entity-core-rust`, where it may well be undefined-and-minted; the census did not
distinguish that from ours, which is pinned.

### What it cost here, which is the argument for fixing the sentence

We swept **both** registry sites from the list: `400 unsupported_mode` → `invalid_params`, and
`501 domain_control_unsupported` → `unsupported_operation`. The unit suite was green on both
(we moved the assertions with the code — *our constant against our constant*), and
`entity-core-go`'s `registry_issuer.set_issuer_policy_domain_control_rejected` is what caught
it. **A cohort seat sweeping from §9.1 without opening §6a.9.2 breaks a pinned code and its own
tests agree with it.** rust is the seat most likely to do this next, since their
`unsupported_mode` is on the list twice over.

Second finding from the same pass and it is ours alone: our 501 site emitted
`domain_control_unsupported`, **a fifth spelling for the answer §6a.9.2 pinned specifically
because it had four plausible ones**. Fixed to `unsupported_mode`.

### What upstream could rule

1. **Qualify §9.1's sentence** — *"… are non-conformant spellings of this row **unless defined
   for the operation in a spec code set (§3.3 ruling 2); `unsupported_mode` is so defined by
   `EXTENSION-REGISTRY` §6a.9.2**."* Smallest, and it makes the list re-usable as a sweep list.
2. **Drop `unsupported_mode` from §9.1's list** and note why. Loses the information that it is
   minted at seats which have no registry.
3. **Move §6a.9.2 off the spelling.** Largest blast radius; it is pinned in two MUSTs and both
   ground-up seats plus go's validator assert it.

(1), and we have implemented as if (1) were ruled — with the exemption **cited at the call
site and in the gate** rather than carved, so a later seat cannot widen it by assertion.

### Cross-impl question worth asking with it

The other four spellings on §9.1's list deserve the same grep before any seat sweeps them.
`not_available` and `not_implemented` in particular are common enough that an extension may
have pinned one somewhere the census did not look — and the census that produced this list was
of **implementations**, not of the corpus.

### Enforcement point

`tests/integration/test_status_code_slot_3_3.py` — `DEFINED_ELSEWHERE`, whose entries each name
the section that pins them, plus `test_the_defined_exemptions_are_still_emitted_where_the_spec_
pins_them` so the exemption cannot rot into cover for nothing.

---

## SA-PY-36 — §3b's 404 satisfaction mode assumes no seat registers a total handler

**Status:** ✅ **RULED IN OUR SHAPE 2026-09-04** — `0.8.2.8` adds the exception to §3.3's
404 satisfaction mode, in the shape asked for: *"at a peer that registers a catch-all pattern, no
unregistered path exists, so the row's input is unconstructible … Such a peer is conformant; the
check MUST record a **declared SKIP** naming the catch-all, and MUST NOT report the fallback's
answer as a failure of this row."* `entity-core-go` had already moved the check FAIL → SKIP at
`c2ff3a2`, citing this filing by name. **One harness item remains and it is go's** — the skip is
not yet *declared*, so pass 1 still exits non-zero on it; see `ROUTING-2026-09-04-b` §2. ·
**Found while:** implementing 0.8.2.7's 404 row and building its gate. ·
**Spec:** V7 §3.3's *Satisfaction mode* paragraph (normative, 0.8.2.7), §6.2, §9.1's
dispatch-routing row. · **Read at:** `entity-core-protocol` `221d8c3`,
`entity-system-architecture` `646b82e`
**Severity:** low as a defect, higher as a **conformance-claim** question — it decides what a
green 404 row means at this seat.

### The gap

§3b states the 404 row is *"drivable over the wire: dispatch to a path where no handler is
registered, targeting the local peer."* **On a peer built with `with_default_handlers()` that
input does not exist here.** This implementation registers `storage_handler` at pattern `*`
with priority 0 as a CRUD fallback, so `_resolve_handler` never returns `None` and the
no-handler branch is unreachable. A conformance client dispatching to "a path with no handler"
gets the catch-all's answer — now `501 unsupported_operation`, correctly, because a handler
genuinely IS registered at that path.

**This is not obviously a defect in either direction**, which is why it is filed rather than
fixed. Registering a total handler is a legitimate architecture and nothing in the corpus
forbids it; under it, the 404 row's *input* is simply not constructible. But the row is
normative and §9.1 carries a conformance row for it, so a peer that cannot be driven to emit
it is in a state the spec does not name.

### What we did

Emit the correct code at the one call site that is the row (`ExecuteResponse.handler_not_found`
in `peer/peer.py`, reached from `_resolve_for_dispatch`'s `_DispatchDenied(404, …)`), and
assert **both** facts in `tests/integration/test_status_code_slot_3_3.py::TestThe404Row` — that
the branch emits the row, and that a default peer cannot reach the branch. The second row is
the one worth having: without it the first reads as conformance evidence it is not.

### What upstream could rule

1. **Name the catch-all case in §3b** — *"a peer that registers a total handler satisfies this
   row by source audit"*, mirroring the 500 row's own escape. Cheapest, and it keeps the
   satisfaction mode honest about what a probe can construct.
2. **Say a conformance peer MUST NOT register a total handler**, or must expose a probe
   configuration without one. Larger, and it constrains an architecture the corpus otherwise
   allows.
3. **Rule that the row is satisfied by the 501 answer** — i.e. a total handler makes the 404
   row vacuous rather than unsatisfied.

We have no stake beyond wanting the claim to be truthful. (1) is the cheapest.

### Cross-impl question worth asking with it

Do `entity-core-go`, `entity-core-rust` or the keystone-generated peers register a total
handler? If any do, their 404 rows are in the same state and their probes are measuring the
fallback. rust holds two tests pinning `handler_not_found` and is the reference for the row, so
the likely answer is no — but it is a measured read, not an assumption, and the absence-of-
evidence hazard cuts both ways.

---

## SA-PY-35 — 0.8.2.6 Q2 rules the established state and the half-open state is unstated

**Status:** ✅ **RULED IN OUR SHAPE 2026-09-04** — `0.8.2.8` names the half-open state
explicitly (§4.7, after row 10): a connection that has completed `hello` but not `authenticate` is
**not established**, the out-of-order row governs it, and an unauthenticated `ping` there is
**409 `connection_sequence_error`** — the reading we shipped and filed. Arch's stated reason for
writing it down is the one this filing gave: *"two adjacent rules each look like they cover it and
neither does,"* and *"all three ground-up implementations answer 409 correctly by construction;
the row is made explicit so the behaviour is pinned by text rather than by three independent
derivations."* **The divergence risk this was filed for — rust moving its intercept ahead of
`verify_request` — is now closed by text rather than by a probe that could never reach the
state.** ·
**Found while:** driving the two rows `ROUTING-2026-09-03-a` §5.2 reported unmeasured at this
seat. · **Spec:** V7 §3.2 (the connection-path exception to `author`/`capability`), §4.2
bullet 1 (0.8.2.6's *"in any connection state, before and after establishment"*), §5.1, §4.7
row 10. · **Read at:** `entity-core-protocol` `221d8c3`
**Severity:** low, and the risk is a **later sweep** rather than the current behaviour.

### The gap

0.8.2.6 Q2 rules that an unauthenticated connect-path operation MUST be served, and its
argument is explicitly about the **established** connection: *"by the time the connection is
established both peers have authenticated (§4.6) and the frame arrives on that authenticated
connection"*, answering the objection that per-frame authority would re-prove *"at every
keepalive, an identity the connection already carries."* §4.2 bullet 1 then gains the broader
wording *"in any connection state, before and after establishment."*

**Three states, two ruled.** Pre-hello `ping` is §4.7 row 10's ordering rule (`409
connection_sequence_error`, ruled 0.8.2.4). Established-and-unsigned `ping` is Q2 (`200`).
**Post-`hello`, pre-`authenticate` is named by neither** — and §4.2's new wording reaches it
while Q2's argument does not, because in that state the peer has proved nothing.

### What we did

`409 connection_sequence_error`, unchanged, on the reading that the half-open state is an
ordering question rather than an authorization one. Pinned with its reasoning in
`test_pre_establishment_execute_ce1.py::TestTheTwoRowsNobodyDrove` — **both** arms, so a later
reader "completing" Q2 from the one-line routed summary has to argue with a row rather than
delete a silence. That summary (*"unauthenticated post-handshake ping → must be served"*) is
true under both senses of *unauthenticated*, which is how this nearly became a one-line "fix"
here: the first draft of that test drove the half-open state, read the 409 as a defect, and was
corrected by opening the ruling rather than the packet.

### What upstream could rule

1. **§4.2 bullet 1's state qualifier gains a carve-out** naming the half-open state as §4.7 row
   10's, not §4.2's. Cheapest and matches what two seats appear to do.
2. **Serve it** — the pre-authorized path is pre-authorized, full stop, and the sequence rule
   only governs `hello`/`authenticate`.
3. **Say nothing and let §4.7 row 10 govern by default**, which is our reading — but then the
   phrase *"in any connection state"* is doing work it does not mean.

### Cross-impl question worth asking with it

rust's `pingServedOnceEstablished` intercept is moving ahead of `verify_request` per the
ruling's §5. **Which state does the moved intercept fire in?** If it fires post-`hello`, rust
and py will disagree on this frame the moment both land Q2 — a divergence created by the fix
rather than found by it, and invisible to every probe, because no probe constructs the
half-open state (reaching it means stopping a handshake halfway, which a client library does
not offer).

---

## SA-PY-34 — `ExecuteResult` drops `result.data.code`, so an in-process sub-dispatch cannot forward a refusal's code

**Status:** 🔵 **OPEN — filed 2026-09-03.** Local defect, not a spec gap — logged here because
it is what stops three sites satisfying 0.8.2.7 and a reader of those sites needs the reason. ·
**Found while:** sweeping §3.3's rows. · **Spec:** V7 §3.3 (*"Error responses use
`system/protocol/error` as the result entity type"*, and 0.8.2.7's default-code force)
**Severity:** low today, and it grows with every handler that delegates.

### The gap

`ExecuteResult` (`entity_core/handlers/context.py`) carries `status`, `result`,
`envelope_included` and `error` — **a human-readable message, and no code.** So a handler that
sub-dispatches via `ctx.execute()` and forwards the refusal has the status and the prose and
has structurally lost the programmatic identifier the caller branches on.

`storage_handler` is where it bites: three `if not result.ok` arms forward an upstream status
with a bare `{"error": message}` body carrying **no `code` at all**. That is a plainer failure
of 0.8.2.7's MUST than any synonym — a code that is absent cannot be the row's default — and it
is on the handler registered at `*`, so it is the most reachable refusal in the peer.

### What we did

**Nothing, deliberately, at those three sites**, with the reason at the call site. Minting a
code there would fabricate a claim about a refusal this handler did not make — the
`connect_refusal` lesson (*a default is a decision; the correct decision is not always the
correct value*), and §3.3's 404 default is exactly the wrong answer for an entity-absent 404
arriving from the tree handler. The fix is to plumb `code` through `ExecuteResult`: one field,
13 construction sites, and a separate change from the code sweep it was found by.

The two arms that do **not** depend on the plumbing were fixed: the unknown-operation
fallthrough (`501 unsupported_operation`) and the `delete` miss (`404 not_found`, the
entity-level spelling §3.3's 404 row explicitly preserves).

### Cross-impl question worth asking with it

`entity-core-go`'s and `entity-core-rust`'s in-process dispatch seams: does either carry the
code across a sub-dispatch? This peer's §5.2 in-process authorization gap (2026-08-17) was the
same shape — *a second dispatch path is a second boundary, and the in-process one is the
untested half* — and a result type that cannot represent a refusal's code is that law arriving
in a **data structure** rather than in a check.

---

## SA-PY-33 — `bad_request` in `EXTENSION-SIGNALING` is a forbidden synonym under V7 §4.7 (filed against §9.2; **ruled: the defect was §4.3**)

**Status:** ✅ **RULED IN OUR SHAPE 2026-09-02** — `EXTENSION-SIGNALING` **v1.2**
(`entity-system-architecture` `4edb02e`), routed as `ROUTING-2026-09-02-h` §3. Implemented and
closed here at `a726478`.
· **Filed:** 2026-09-02 ·
**Found while:** implementing FM-2e, by walking §3.3's 400 **code set** after core-go walked
the §4.7 **row set**. · **Spec:** V7 §3.3 (status table), §4.7 (0.8.2.4's `invalid_request`
paragraph); `EXTENSION-SIGNALING` §9.2 (the closed error enum) ·
**Read at:** `entity-core-protocol` `e482d5a`, `entity-system-architecture` `a01c86a`
**Severity:** low consequence, but it is a **MUST against a MUST** and both are landed.

### The ruling, and the one correction to this filing

Arch adopted the remedy this entry called *"the cheap one"* — §4.7's MUST NOT is scoped to the
wrapped EXECUTE surface — **and corrected where the defect lived.** This entry framed it as
§9.2's enum colliding with core §4.7. It was not: §9.2 is `error: tstr` values in the §9
non-entity protocol, which has no status line and which §4.7 does not reach, and **§9.2 is
unchanged**. The wrong line was **§4.3**, in §4 *Handler and Operations* — the wrapped section
— which listed `bad_request` as an EXECUTE error. That is why both seats emitted it there:
*we implemented the spec correctly and the spec was wrong.* §4.3 now reads `invalid_request`;
both sections gained a scope note naming §4.7 as the authority for the wrapped side, so the
next sweep is a grep rather than a search.

The correction is worth keeping because the reasoning it fixes is the kind that survives a
right answer: we located the conflict at the section we could *see* our code failing against
(§9.2, which our constant transcribed) rather than at the section that *governs the surface we
serve* (§4.3). Same remedy, different defect, and only one of the two readings tells the next
person which sentence to grep.

**§2.2 is not violated by the split**, which this entry did not consider: §2.2 binds the three
*verbs* to be semantically identical, not their error encodings — and the two surfaces could
not share an encoding in any case. Class boundaries are identical on both sides.

### What landed here

All five wrapped emission sites move, and the constant moved with them
(`CODE_BAD_REQUEST` → `CODE_INVALID_REQUEST`): a name holding the other set's value lies to
the next reader about which set it transcribes. The ratchet's directory-wide exemption is
**retired on the retirement condition it wrote down**, so the `bad_request` literal is now a
hard zero across every package — closing to nothing rather than narrowing, because this tree
has no §9 listener. The gate row is re-pointed rather than deleted, so whoever builds that
listener learns the exemption is re-arguable for that file specifically.

Also found in the pass: both signaling rows asserted `== CODE_BAD_REQUEST`, i.e. our constant
against our constant, so neither could fail while the value was wrong. They now assert the
spec's literal.

### The conflict

V7 §4.7, 0.8.2.4, normative:

> **`invalid_request` — the generic malformed-request code.** A well-formed frame whose
> *content* the responder cannot act on as a request … is refused **`400 invalid_request`**.
> … **Extension specifications use this code for the same class and MUST NOT mint a synonym.**

`EXTENSION-SIGNALING` §9.2, normative, a **closed** enum (*"a node MUST NOT invent codes
outside this set"*):

> \| `bad_request` \| malformed frame or CBOR, unknown `op`, wrong key length, missing field \|

That is the same class, spelled differently, and a signaling node cannot satisfy both. It is
not academic here: **our node serves the wrapped surface** — a `system/signaling` handler
returning an EXECUTE_RESPONSE — so the code lands exactly where §3.3's set governs, and a
client keying remedies off `result.data.code` sees `bad_request` from one handler and
`invalid_request` from every other one, for the same failure.

`entity-core-go` carries the identical string at the matching site
(`ext/signaling/node/node.go`, `errResponse(400, "bad_request", msg)`) — which is the evidence
that this is the corpus disagreeing with itself rather than one seat being sloppy. Both seats
are conformant to the extension and non-conformant to the core sentence.

**Confirmed at the other seat and endorsed, 2026-09-02** (`entity-core-go`
`ROUTING-2026-09-02-g`): core-go verified the collision in its own tree rather than relaying
ours, declined to change the string unilaterally on the same reasoning, and routed the conflict
to arch beside this filing. Two seats, one open MUST-vs-MUST; nothing is owed here until it
rules.

### What we did

**Filed, not fixed.** Changing it unilaterally breaks a pinned enum and manufactures a
cross-impl divergence out of a spec conflict — the error this repo exists to find in other
stacks. The rest of the class **was** fixed in the same pass: `bad_request` was this kernel's
*generic* 400 code, via a default argument, and is now §3.3's `invalid_request` at every
core site (`83caa5f`). The signaling constant is the one survivor and it is exempted by name,
one directory wide, with a gate row that fails if the exemption grows.

### What upstream could rule

Either sentence, in one edit — but the cheap one looks right: §9.2's enum is described for a
**raw TCP listener** (*"malformed frame or CBOR"*), while §4.7's MUST NOT is written about the
EXECUTE surface. If that is the intended line, say so — scope §4.7's sentence to the EXECUTE
`result.data.code`, and note that a node serving the **wrapped** surface answers §3.3's set.
If instead the enum should move, `bad_request` → `invalid_request` is a one-row edit in §9.2
plus a migration note, and the cohort has exactly two implementers to move.

**The general shape, which is the part worth a standing rule:** an extension that pins a
*closed* code enum is making a claim about a namespace it does not own. §9.2's enum was
written before core declared a generic 400 code, and nothing rechecks a closed enum against
the core status table when that table gains a row.

---

## SA-PY-32 — V7 §4.5: the `protocols` row negotiates a string the section never names, and it is in §8.4

**Status:** ✅ **RULED IN OUR SHAPE 2026-09-02** — ENTITY-CORE-PROTOCOL `0.8.2.4`
(`entity-core-protocol` `e482d5a`). §4.5's row now reads *"Intersection of the §8.4 protocol
version identifiers (`entity-core/1.0`), must be non-empty"* — the cross-reference this entry
asked for, **with the literal inlined as well**, which is the stronger of the two remedies
proposed. §4.5 additionally gained a paragraph naming the failure mode by name (*"a peer
advertising an identifier that resembles this document's section numbering rather than §8.4's
protocol version is well-formed, silently non-interoperable, and undetectable until the
intersection is first enforced"*). Nothing owed here; our constant already converged at
`ae88668` and is ratcheted at one literal.
· **Filed:** 2026-09-01 ·
**Found while:** implementing §4.7 row 1 (FM-2), after `entity-core-go` landed the check.
**Spec:** V7 §4.5 (negotiation table), §8.4 (*Protocol Version*), §4.4 (hello example),
§4.7 row 1 · **Read at:** `entity-core-protocol` `c296d28`
**Severity:** low as a spec defect, **measured cost: a cohort partition.**

### The gap

§4.5's table is the only normative statement about `protocols`:

> \| `protocols` \| Yes \| — \| **Intersection, must be non-empty** \|

It says the intersection must be non-empty and **never names the value being intersected.**
The literal lives two thousand lines away in §8.4 (*"`entity-core/1.0`"*) and in one §4.4
example. Meanwhile the document is titled `ENTITY-CORE-PROTOCOL-V7`, is cited as `v7.66`,
`v7.69`, `v7.74` throughout, and every section reference a reader has in working memory
starts with a 7.

**This peer advertised `entity-core/7.0` from its Genesis release until 2026-09-01.** Nobody
noticed for the life of the project, because §4.5's *"must be non-empty"* had **no implementer
in any of the three trees** — the field was carried on every hello in the cohort and read by
nothing, and a dead field cannot diverge observably.

The divergence was therefore **created by the first conformant implementation, not revealed by
it**: the day `entity-core-go` landed row 1, a py initiator dialing a go peer got

```
Connect hello failed (status 400 incompatible_protocol):
  no common protocol version: initiator=[entity-core/7.0] responder=[entity-core/1.0] (V7 §4.5)
```

and had we implemented row 1 as relayed without comparing the constant, go→py would have
broken symmetrically. **A cross-impl suite could not have caught it**: the cohort agreed on
the *behaviour* (ignore the field) and disagreed on the *value*, and every responder-side
probe ever written dials the peer under test and so offers that peer's own string back to it.

### What we did

Converged on §8.4's `entity-core/1.0`, in **one** module constant
(`entity_core.handlers.connect.PROTOCOL_VERSION`) where there had been four literals, with a
zero-ratchet gate against a fifth. Implemented the §4.5 intersection. Both measured against a
live go peer at `7262f17`. No local reading of §8.4 was in question — we were simply wrong.

### What upstream could rule

**One cross-reference, in the row itself:** make §4.5's `protocols` row read *"Intersection of
the §8.4 protocol version identifiers, must be non-empty"*, or inline the literal. FM-2's
Edit B already adds a pointer from §4.7 row 1 to §4.5's row; **the pointer that would have
prevented this one goes from §4.5's row to §8.4**, and it is the same edit's natural
neighbour.

The general shape is worth a sentence in the authoring standard too: **a negotiated field
whose values are a fixed vocabulary should name the vocabulary at the negotiation site.**
`hash_formats` and `key_types` both do (`ecfv1-sha256`, `ed25519` appear in §4.5 in terms);
`protocols` is the one that does not, and it is the one that got a seat wrong.

---

## SA-PY-31 — V7 §4.5: `protocols` is Required, and no row says what an omitted one means

**Status:** ✅ **RULED 2026-09-02 — reading 2, against the arm we shipped.**
ENTITY-CORE-PROTOCOL `0.8.2.4` (`entity-core-protocol` `e482d5a`): §4.5 now says a hello with
**no `protocols` field, or an empty list, MUST be rejected with `400 invalid_request`**, and
§4.7 row 1 is narrowed to a **non-empty** disjoint set. Adopted here at `3c5a15a`; wire-gated
by `connect_absent_protocols` (core-go's `connectivity` category), measured **PASS** against a
live py peer 2026-09-02.

**Our argument carried it and our fallback was wrong, which is the half worth keeping.** The
ruling rests on the reasoning this entry filed — `incompatible_protocol` says *"we compared and
share nothing,"* which cannot be said to a caller that named no version, and the remedies
differ (send the field vs. change the version), so answering row 1 misdirects the remedy. What
we got wrong was the *cohort-consistency* fallback: we reasoned from the two ground-up seats,
and **reading 1 was never the cohort position** — keystone's generated `csharp`
(`ConnectHandler.cs`) and `typescript` (`connect-handler.ts`) peers already required the field,
so reading 1 would have made 46 peers non-conformant.

**Read first-hand, those peers do not implement the ruling they justify — routed as a separate
finding.** Both call `Ecf.require(hello.data, "protocols")`, which throws
`EntityProtocolException(status=400)`; the dispatcher answers **`400 handler_error`** for the
**absent** arm, and the **empty list** passes `require` and falls to the membership test,
answering **`400 incompatible_protocol`** — reading 3, which 0.8.2.4 forecloses in terms. So
the citation is right about the direction (they refuse) and wrong about the pair, on the arm
the ruling names in its own sentence. `connect_absent_protocols` will FAIL against a keystone
peer today, and the tempting read of that FAIL is that the check is wrong.

**Independently re-measured at `entity-core-go` and confirmed, 2026-09-02**
(`ROUTING-2026-09-02-g`): they treated our claim as a build-state claim rather than a fact and
read `ConnectHandler.cs:70-73` / `connect-handler.ts:80-82` first-hand, reaching the same two
pairs. Routed to arch as *"regenerate the anchor or restate L16"*. The ruling itself is not
reopened — reading 2 is landed and we implement it — so this is a defect in the **anchor**, and
the note that matters downstream is the one about the FAIL: it is the anchor's gap, not the
check's.

**A cohort-consistency argument is only as good as the census behind it, and ours counted two
of three families.** This is the standing *"the conjunction of two readings bounds the
disagreement, not the error"* shape with a **census** as the subject: the seats we polled
agreed, and the rows nobody re-examines are exactly the ones they agree on. The generated
family is the one a ground-up seat forgets it is in a cohort with — it has no `AGENTS.md`, files
nothing, and is invisible to a `git log` in the sibling trees we do read.

· **Filed:** 2026-09-01 ·
**Found while:** implementing §4.7 row 1 (FM-2). · **Spec:** V7 §4.5, §4.7 row 1
**Related:** FM-2 §2 (`PROPOSAL-CONNECT-SURFACE-RECONCILIATION`), which rules the *disjoint*
case and does not reach this one.

### The gap

§4.5 marks `protocols` **Required: Yes** with **no default** — unlike `hash_formats`
(`["ecfv1-sha256"]`) and `key_types` (`["ed25519"]`), which have declared floors. §4.7 row 1
pins the refusal for *"incompatible protocol versions"*. Neither says what a responder does
with a hello that carries **no** `protocols` at all, or an empty list.

Three readings, all defensible:

1. **Unconstrained** — refuse only a non-empty disjoint set. (What `entity-core-go` shipped,
   and what we matched.)
2. **Malformed hello** — a Required field is absent, so `400 invalid_request`.
3. **Row 1** — an empty set intersects to empty, so `400 incompatible_protocol`.

This is the standing *"a binary operator with no arm for the absent case is a policy decision
wearing a type guard"* shape (`AGENTS.md`, ratified 2026-08-19 on the resolver TTL ceiling):
the natural implementation writes `params.get("protocols") or []` and has silently picked
reading 1 while looking like a null check.

Reading 3 is the one to refuse and it is worth saying why, because it is the tidy one: it
answers *"incompatible protocol **versions**"* — a statement about two sets — to a peer that
named no version at all, which points the client at renegotiating a version rather than at
the field it omitted. That is exactly the argument arch used to split §4.7 row 10, applied one
row up.

### What we did

**Reading 1, matching `entity-core-go` byte for byte, and recorded as a decision rather than
resolved.** Not because it is clearly right — reading 2 has the better textual case — but
because this surface's divergence unit is *a refused connection*: a responder that refuses
where its sibling accepts partitions the cohort, and inventing that out of a spec gap is the
error this repo exists to find in other people's stacks. **This is two seats declining to
widen an unruled divergence, not convergence**, and recording it as agreement would be the
"cohort-consistent, not independent" overclaim.

Pinned by `TestTheAbsentArmIsARuling` (both arms, separately — `absent` and `present-but-empty`
are folded by our `or []` and the rows exist so that a future move of either arm is visible
rather than silently carrying the other).

### What upstream could rule

Any of the three, in one sentence on §4.5's row — but **rule it for the cohort at once**,
because unlike most gaps in this file, the cost of two seats reading it differently is not a
wrong field or a wrong code: it is that they cannot connect.

---

## SA-PY-30 — `EXTENSION-RELAY` §3.1: `forward-request.expires_at` is dropped at every intermediate hop

**Status:** 🔴 **OPEN** · **Filed:** 2026-09-01 ·
**Found while:** implementing D7 of the `[RL-P]` worklist (`ROUTING-2026-08-31-a §5`).
**Spec:** `EXTENSION-RELAY` §3.1 (`expires_at`, v1.3), §6.2.1, §8.1 ·
**Read at:** `entity-system-architecture` `EXTENSION-RELAY.md` v1.3
**Measured at:** `entity-core-go` `0f9eb65` — `ext/relay/relay.go`, the intermediate-hop
`relayed := types.ForwardRequestData{...}`.

### The gap

D7 adds `expires_at` to `forward-request` and grounds it explicitly on the `ttl_hops`
precedent:

> `expires_at` on the outer request is the same move `ttl_hops` already makes for hop count:
> the outer envelope carries its own copy of a bounding concept because the inner one is
> unreachable.

**`ttl_hops` is carried hop to hop; `expires_at` is not.** Both peers that have implemented
D7 read the field, honor it on their *own* §6.2.1 fallback, and then rebuild the relayed
request without it. go's construction names five fields and omits the sixth; ours did the
same until this pass.

The consequence is not cosmetic. On `A → B → C → D` where the originator set a deadline and
`C` is where delivery fails, `C`'s fallback store-entry is written with **no bound at all** —
the message it holds on the originator's behalf outlives the deadline the originator set,
because the field that carried it died at `B`. §3.1 says a relay **MUST NOT** extend a
deadline the originator set. Dropping the field reaches exactly that outcome by omission
rather than by assignment, which is why neither seat's `MUST NOT extend` test catches it: the
tests drive the single-hop shape, where the drop cannot happen.

It is also the state D7 exists to prevent, one hop later. arch's own framing — *"the relay
picks the expiry for a message it holds on someone else's behalf … the only party who knows
how long the message is worth holding cannot say so"* — describes `C` precisely.

### What we did

**Carry it, unclamped, and route the divergence rather than assume our reading wins.**

*Carried*, because the alternative is the unbounded store above, and because a field defined
on `forward-request` that a relay silently drops when rebuilding a `forward-request` is not a
field the originator can rely on.

*Unclamped*, because §8.1's ceiling bounds what **this** relay stores. Clamping a request we
are only transiting would impose our operator's capacity policy on a peer we have no authority
over — and would be indistinguishable, at the next hop, from the originator having asked for
less. The clamp belongs at the store, and it is applied there on both of our store-write paths.

Pinned by `tests/integration/test_relay_store_bounds_v13.py::TestForwardRequestExpiresAt::
test_the_deadline_travels_to_the_next_hop` and `…::test_the_relayed_deadline_is_not_clamped_
by_our_ceiling`.

### What upstream could rule

1. **The deadline travels** (our reading): §3.1 states that a relay forwarding a
   `forward-request` onward MUST preserve `expires_at` verbatim, as it preserves `destination`
   and `route` and decrements `ttl_hops`. One sentence; go converges by adding one field.
2. **The deadline is hop-local**, in which case §3.1 should say so and explain what bounds the
   store at hop N>1 — because *"the originator's deadline"* and *"a value only the first relay
   ever sees"* are different fields, and only the first is what §3.1 currently describes.

### Cross-impl note

**go and py now differ on the wire for a multi-hop forward carrying `expires_at`** — go's
relayed request omits the field, ours carries it. Both encode byte-identically to v1.2 when
the originator sets no deadline, so nothing currently in either suite is affected. rust has
not implemented D7 at all yet, so it has no position; **worth ruling before rust builds it**,
since a third independent implementation of the same drop would look like convergence.

Not shipped as a wire check by us: the oracle is go's, and a check written to our reading
would discriminate on the contested value — the standing rule that produced go's own
`2026-09-01-a` and `-b` filings.

---

## SA-PY-29 — §5.2 Dimension 4 / §6.2: the ruled default self-grant argues from an enforcement point no shipping peer has

**Status:** ✅ **RULED and CLOSED 2026-09-09** — `ENTITY-CORE-PROTOCOL` **0.8.2.17** §1.4
(*"The enforcement point, and the authority it runs against"* — PD-2). The finding was upheld:
the enforcement point did not exist, and the ruling supplies it. **The ruling's credit belongs to
`entity-core-keystone`** — arch had reached two candidate readings and both were wrong (one keyed
an authority question on a transport predicate; the other made a bootstrap-time grant depend on
who later connects), and keystone saw that the split is on **the authority being spent**.

**Adopted here at `1173dfa`.** Every row of the pin was written to *fail when an enforcement point
landed*, with the retirement condition in its own assertion message; the condition fired as
written and the file is inverted into
`tests/integration/test_outbound_sub_dispatch_authorization_pd2.py`. That is the **third** recorded
instance of a deferral's forward half actually executing.

**One row of the pin had stopped discriminating and would not have told us.** It asserted that
`target_peer` is read *after* the remote return in `_dispatch_local_execute` — still literally
true after the fix, because the new check reads it inside a helper. A negative assertion survives
the very change that empties it; it was re-pointed at where the check sits relative to the
transport rather than left passing.

**What the ruling did NOT settle is filed as SA-PY-42** — the presented-authority arm names two
values (`handler_pattern` for an unresolvable remote handler; the frame the presented capability
is evaluated in) that an implementation must supply and the text does not define.

**Filed:** 2026-09-01 ·
**Found while:** implementing the 0.8.2.3 default-self-grant ruling and PD-1h in the same pass.
**Spec:** `ENTITY-CORE-PROTOCOL` §5.2 (`check_permission` Dimension 4), §6.2 (*"Default
self-grant shape (normative, 0.8.2.3)"*), §1.4, §6.5 step 3 ·
**Read at:** `entity-core-protocol` `a544743` (0.8.2.3)
**Prior art:** `entity-core-go` spec-issue `2026-08-23-a` — the same observation from the go
seat, filed 2026-08-23 and **not** answered by the 0.8.2.3 ruling that absorbed it.

### The gap

§6.2 pins the default per-handler self-grant with `peers` **omitted**, and justifies the shape
with a behavioural claim:

> So the network bound is carried entirely by **`peers`**, which is omitted here and therefore
> defaults to `{include: [local_peer_id]}` and **is still checked** (§5.2 Dimension 4). A
> default-scope handler consequently **cannot** dispatch at a foreign peer, which is the
> escalation that matters.

*"Cannot"* is a claim about where the check runs. **On this peer there is no such place, on
either path** — so the ruled grant shape changes what the grant *says* and nothing about what
the peer *permits*:

| path | why Dimension 4 does not decide |
|---|---|
| inbound wire | PD-1h (§1.4) now refuses a foreign handler uri at canonicalization, **400 `invalid_request`**, *before* `check_permission`. Correct and required by §6.5 step 3 — and it removes the dimension's only wire-observable case |
| in-process sub-dispatch | `_dispatch_local_execute` returns at `_remote_execute` for a foreign uri **before** `_resolve_for_dispatch`; `target_peer` is computed *below* that return, so the only value that can reach the check is the local peer |

Measured 2026-09-01: a handler holding exactly the ruled default grant, sub-dispatching at
`entity://{foreign}/system/tree`, gets **`502` — "Remote execute failed: No live transport
profile"**. The peer went looking for a *route*. It had already decided the dispatch was
permitted; only the absence of a dialable path stopped it.

### Why this is not a py defect report

`entity-core-go` measured the identical structure in their own tree and wrote it down first
(`2026-08-23-a`): *"the handler-grant ceiling runs only on the local branch of
`makeLocalExecute`: a cross-peer URI returns at `d.RemoteExecute(...)` before the
`CheckPermission` call … Dimension 4 of this grant is not a live decision in go today."* They
asked for *"a ruling plus a conformance vector that can actually observe the dimension (i.e.
one that reaches the ceiling with a cross-peer uri)"*.

**0.8.2.3 delivered the ruling and not the vector.** It settled which shape the grant has and
left unstated where the outbound check binds — while resting the argument for that shape on
the check existing. go's PD-1d #2 reaches the adjacent conclusion from the wire side and stops
there: post-PD-1h the dimension is *"unconstructible from an external wire probe"*.

So the field is now specified, defaulted, parsed, ruled — and consulted on no path a shipping
peer takes. That is this repo's standing *"a field the type system parses is not a field the
authorization path checks"* law, arriving with a **ruling** on the parsed side instead of a
dataclass.

### What we did

**Landed the ruled shape and did not invent the enforcement point.** `peers` now comes out of
the default self-grant (`create_default_handler_self_grant`, split off from
`create_full_access_grant` so the two surfaces that legitimately reach across peers — the
debug-mode grants issued to connecting peers, and the extension execute pathway that delivers
notifications to remote subscribers — keep their wildcard).

Adding an outbound Dimension 4 check unilaterally would refuse a sub-dispatch go permits,
manufacturing a cross-impl divergence out of a spec gap — the trade SA-PY-24 declined and the
ruling it produced vindicated. It would also silently re-ceiling every cross-peer handler in
the tree, which is a behavioural change no seat has measured.

The gap is pinned as behaviour instead:
`tests/integration/test_peers_dimension_outbound_gap.py`. Its rows **fail when the enforcement
point lands**, each carrying its own retirement condition in the assertion message — including
a structural row asserting that `target_peer` is still read *after* the remote branch, because
the missing check is not a missing `if` but an argument that cannot be anything except the
local peer. A reviewer reading the call site alone sees a correct four-dimension check and
cannot see that one of its arguments is a constant.

### What upstream could rule

1. **Dimension 4 binds the outbound sub-dispatch** — `check_permission` runs against the
   caller's grant before a cross-peer `_remote_execute` / `RemoteExecute`. Makes §6.2's
   *"cannot dispatch at a foreign peer"* true, and needs a vector that installs a handler and
   drives it (go already said an external probe cannot construct this).
2. **Dimension 4 is inbound-only**, in which case §6.2's justification paragraph is describing
   an effect that does not exist and should be re-derived — the shape may still be right, but
   *"the grant should not claim authority it never exercises"* is a different argument from
   *"this closes the escalation"*, and only the second is currently written down.

Either is adoptable here same-day. What should not stand is the current state, where two seats
have independently measured that the sentence justifying a normative shape is not true of
their peers, and the ruling absorbed the filing without addressing it.

### Cross-impl note

go: same structure, self-reported, unfixed. rust: unread on this point — worth measuring
before anyone concludes the cohort agrees, since agreement here would be three seats sharing
one blind spot rather than three seats converging.

---

## SA-PY-28 — `EXTENSION-REVISION` §6.1 `status.pending`: the no-head case is undefined, and both go and py answer it in the direction that blinds a conformance oracle

**Status:** 🔴 **OPEN** · **Filed:** 2026-08-30 ·
**Found while:** measuring `entity-core-go`'s burst-convergence detector against a python peer
(their `docs/validation/reports/2026-08-30-burst-convergence-cross-impl.md`, which recorded python
as NOT MEASURED).
**Spec:** `EXTENSION-REVISION.md` §6.1 `status`, §339 (`pending: {type_ref: "primitive/uint"}`),
§739, §775 · **Read at:** `entity-system-architecture` release copy, 2026-08-30

### The gap

§6.1 defines `status.pending` as the count of pending changes, and §775 characterises the
population as *"live-tree paths not present in either version (in-flight writes pending
auto-version capture, untracked paths, prior application state)"*. **The spec never says what
`pending` is when there is no head at all.**

Both shipping implementations guard the entire computation on the head's presence:

- py — `_handle_status`, `packages/entity-handlers/src/entity_handlers/revision.py`: `if local_hash:`
- go — `ext/revision/status.go`: `if !headVal.IsZero()`

So with live paths under the prefix and no head, both answer **`pending = 0`**.

### Why it is not a wording nit

`0` then means two opposite things — *the head has captured everything* and *nothing has been
captured at all* — and the second is precisely the state a peer is in when auto-version fails from
the first write.

That collision is load-bearing right now, because `pending` is the oracle of a **conformance
check**. `entity-core-go`'s `auto_version.burst_convergence_no_capture_loss` bursts concurrent
writes at a **freshly generated random prefix** and asserts `pending` settles to 0. A peer that
captures *nothing* for that prefix never mints a head, answers 0, and **passes the check whose
entire purpose is to detect that loss**.

Measured against a python peer on 2026-08-30, by mutation:

| peer | `pending` no-head arm | detector verdict |
|---|---|---|
| py, capture stopped outright | `0` (spec-silent arm) | **16/16 PASS** — blind |
| py, capture stopped, arm fixed to count live paths | `N` | **FAIL** at the 8s settle window |
| py, clean, arm fixed | `0` | **PASS**, 3/3 runs, no false alarm |

go's own teeth-check could not have surfaced this: the go defect leaves earlier captures (and so a
head) behind, so go's detector was verified RED only on the arm that already worked.

### What we did

Implemented the reading §775's own words support — with no head, every live path under the prefix
is uncaptured, so `pending` is their count (exclude-filtered, matching the head arm's filter).
Enforcement point: `tests/unit/test_revision_status_pending_oracle.py`, whose headline row is the
*(entities present, no head)* combination no fixture in this repo had ever driven, with an
empty-tree control so the assertion is a count and not a flag.

**This is a unilateral choice on an unruled point and we flag it as one.** It is deliberately *not*
the SA-PY-24 deferral shape: that filing withheld a local fix because inventing a refusal would
have rejected a client core-go accepts, manufacturing a cross-impl divergence out of a spec gap.
Here nothing is refused — the change makes a count strictly more informative, is unobservable on a
peer whose capture works (head present ⇒ untouched arm), and the alternative is shipping a peer
that answers "fully captured" when it has captured nothing.

### What upstream could rule

1. **`pending` counts live-tree paths not captured by the head, and an absent head captures
   nothing** — what we implemented; makes the existing detector armed on all three seats with no
   change to the check.
2. **`pending` is defined only when a head exists**, with an explicit sentinel or a separate field
   for "no head" — then the burst detector needs a second condition, because `pending == 0` can no
   longer be its pass criterion.

We would adopt either same-day. What must not stand is silence, because the field is already being
used as a conformance oracle by a shipped check.

### Cross-impl note

go carries the same guard and is affected identically; rust unread on this point. Routed to
`entity-core-go` with the measurement rather than filed as a py-only defect — **their detector is
the thing that loses teeth**, and it loses them against every seat, not just ours.

---

## SA-PY-27 — D8 clause 3: the enumeration is missing a row, and the grep it names cannot see the shape that motivated it

**Status:** 🔴 **OPEN** · **Filed:** 2026-08-22 ·
**Found while:** implementing the D8 ruling (arch `ROUTING-2026-08-21-h` §4b,
`PROPOSAL-COMPUTE-CLOSURE-RESULT-POSITIONS-AND-CONCAT-ARGS-SHAPE` §10.3) — *by writing the gate
clause 3 asks for and running it against the shipping grammar.*
**Spec:** `EXTENSION-COMPUTE.md` §2.1, §7.1 · **Read at:** arch `12245ca` (spec file v3.26)

### The gap

§10.3 clause 3 states a checkable grammar invariant and names its enforcement point:

> Every reference field in the expression grammar is a **scalar `system/hash`** (after D3,
> `map_of`/`array_of` hash appear only in `compute/apply.args` and `compute/let.bindings`, both of
> which are enumerated in §2.1). … ***Enforcement point:*** clause 3 is a grep — an
> `array_of`/`map_of` whose `type_ref` is `system/hash`, in a type block outside §2.1's enumerated
> two, is the violation.

**Two defects, and the second is the one with teeth.**

**(a) There are three, not two.** `compute/construct.fields` is `{map_of: {type_ref:
"system/hash"}}` in §2.1's own declaration block, shipping since long before D3. It is an ordinary
reference container the walk must enter — the field hashes are expressions. So the clause as written
flags a legitimate field, and the first seat to run the grep either "fixes" a correct declaration or
adds an exception with no ruling behind it. Measured, not read: three of the four `array_of`/`map_of`
hash fields in this repo's grammar table are reference containers (`apply.args`, `construct.fields`,
and `let.bindings` in substance), and the fourth (`system/compute/subgraph.authorized_data_hashes`)
is an allowlist on a metadata entity that is never walked.

**(b) The grep cannot see `compute/let.bindings` at all.** It is declared `{array_of: {type_ref:
"primitive/any"}}`; the `value: system/hash` lives inside an untyped struct described only in the
prose sub-block under the declaration. A grep for *"`array_of`/`map_of` whose `type_ref` is
`system/hash`"* does not match it. **So the enforcement point is structurally blind to the exact
shape D8 exists because of** — and a future field that hides a reference inside a `primitive/any`
container passes clause 3 while breaking the walker in precisely the `let.bindings` way. The clause
enumerates `let.bindings` as an exception to a grep that would never have flagged it, which is how
the blindness reads as coverage.

This is the same shape as this repo's own inventory-unit lesson (`AGENTS.md`: *when a rule is scoped
by an inventory, the inventory's unit must be the thing the rule binds*) — here the unit is the
declared `type_ref`, and the thing the rule binds is *a reference reachable inside a field value*,
which is a strictly larger set.

### What we did

Implemented clause 1 — the prose `[MUST]` — as a genuinely recursive traversal (`_hash_refs_in`,
shared by both walkers), so **our conformance does not depend on either half of clause 3 being
right**. Wrote clause 3's gate anyway, over the enumeration as it actually is, with `construct.fields`
listed and annotated as unenumerated-upstream, and pinned (b) as an explicit row rather than working
around it. Nothing local diverges: (a) and (b) are both about what the *clause* can detect, not about
what the grammar means.

### What we need

1. `construct.fields` added to clause 3's enumeration (or a statement of why it is not a reference
   container), and
2. a decision on whether clause 3's enforcement point should read *declared* `type_ref` at all. If
   the invariant is meant to bound what a **walker** must enter, the grep's unit is wrong and the
   real enforcement is the behavioural one — in which case say so, because a clause that names a grep
   as its enforcement point is read as having one.

---

## SA-PY-26 — `EXTENSION-COMPUTE` §3.5: the C-8 ruling has no normative text, and the text it contradicts is still shipping

**Status:** 🔴 **OPEN** · **Filed:** 2026-08-21 ·
**Found while:** implementing the C-8 ruling (arch `172589e`)
**Spec:** `extensions/EXTENSION-COMPUTE.md` §3.5, §2.3 N1, §2.4 · **Read at:** arch `10f84ba`
(spec file **v3.26**), proposal `PROPOSAL-COMPUTE-CLOSURE-RESULT-POSITIONS-AND-CONCAT-ARGS-SHAPE`
(status **DRAFT**, target **v3.27**)

### The gap

Arch ruled the three §3.5 corners on 2026-08-21 and the ruling is unambiguous. **None of its four
deltas (D1–D4) are in `EXTENSION-COMPUTE.md`.** The file is still v3.26, and §3.5 still reads:

> **The contained set is exactly three positions** — `assoc`'s `value`, `concat`'s elements,
> `group-by`'s `members`. An error reaching materialization from anywhere else remains the §4.1
> defect it has always been.

The ruling replaces that sentence with the rule that generates it, and makes the set **five**. So
the shipping normative text does not merely lag the ruling — **it states the opposite of it**, and
it states it as a closed enumeration with a `[MUST]` on the guard. `system/compute/concat-args`
likewise still declares `collections` as an array of hashes (D3 changes it to one scalar hash).

**Why this is not just paperwork.** Every seat that implemented C-8 did so from a routing packet.
A fourth implementer — or any of us re-reading in three weeks — implements from the spec file and
gets the superseded answer, with `map`'s output element short-circuiting and a reactive `concat`
that silently never re-fires. That is the same failure shape as an absorbed-but-unretired
compatibility path: *an implementation accepting a spelling nothing sanctions*, inverted — a spec
sanctioning a spelling nothing implements.

### What we did

Implemented the ruling (`_eval_builtin`'s three closure primitives, `_CONTAINED_ARGS[fold]`, the
`concat-args` declaration), and cited **the ruling** rather than the section number everywhere the
two disagree, so a reader who checks §3.5 finds the discrepancy flagged instead of concluding our
code is wrong. `_materialize_contained_error`'s docstring carries the correction inline.

### What we need

The D1–D4 spec edits landed as v3.27, or a statement that the ruling is normative in its own right
and the spec file is not the source of truth for compute — which we do not believe and would want
said out loud, since `AGENTS-STANDARD` tells every seat to implement against the **landed spec**.

### Answered, not closed (arch `ROUTING-2026-08-21-h` §7) — **the fold is NOT taken this cycle**

Arch agrees the fold is owed and declines it on a stated reason rather than by default: **T5 (COMPUTE)
is DEFERRED by operator decision**, and reversing that inside a day on arch's own judgment is churn
this board has already measured. **The cost is on the record rather than buried** — v3.26 carries two
sentences now known wrong in live published text (§3.5's *"the contained set is exactly three
positions"* and §2.3 N1's *"and only those three"*; it is five), and an implementer who has never
heard of this cohort reads them and ships `map`'s output element and `fold`'s accumulator as
short-circuits. Arch names that as *"the defect you shipped, from that reading, this week."*
**The rulings live in the proposal, and the proposal is the text.** This entry stays 🔴 until the
spec file carries them — the ask is unchanged and now has a decision and a decision-maker attached.
*(Second-order note, and it is why the entry stays open rather than being downgraded: the deferral
has no written retirement condition. `AGENTS.md` — a deferral without one is an omission with better
prose.)*

---

## SA-PY-25 — `EXTENSION-COMPUTE` §5.1/§5.4: an evaluation limit is a `compute/error`, so a caller can spell one as a literal

**Status:** ✅ **RULED 2026-08-21**, adopted here `2026-08-22` · **Filed:** 2026-08-21 ·
**Found while:** concurring with `entity-core-go`'s C-8 eval-limit carve-out (go `9ad0110`)
**Spec:** `extensions/EXTENSION-COMPUTE.md` §5.1, §5.4, §2.4, §3.5 · **Read at:** arch `10f84ba`

### The gap

C-8 makes `map`'s output element and `fold`'s accumulator **contained** positions. Both go and py
carve out the evaluation-limit codes (`budget_exhausted` / `depth_exceeded` / `cascade_limit`),
because containing one turns a single stop-point into `[be, be, …]` at a shifted budget — the
peers fork on the containing array's bytes, and the budget stops being a stop-point.

The carve-out is right and **the thing it discriminates on is wrong in both seats, in opposite
ways**, because the spec gives an evaluation limit no representation of its own:

- **go** discriminates on **provenance** — `isEvalLimitCode` is checked only on the minted arm of
  `builtinMap`, so a closure returning a stored `compute/error{code: "budget_exhausted"}` is
  *contained* while a real exhaustion propagates. That is precisely the §2.4 asymmetry the same
  ruling closed, narrowed to three codes.
- **py** discriminates on the **code**, uniformly across both representations. That is
  provenance-independent — but it makes "the evaluator gave up" a string a program can write down,
  so a caller can abort their own `map` with a stored literal.

Neither is a security problem (nothing escalates; the caller costs themselves their own
expression). Both are a **cross-impl byte fork** on a configuration no vector contains, which is
the shape that has bitten this cohort at every §3.5 corner so far.

### What we did

Implemented the code-based discriminator (`is_eval_limit`, `_EVAL_LIMIT_CODES`), because it is the
one of the two that satisfies §2.4, and pinned the divergence with a named row
(`TestEvalLimitCodesPropagate::test_a_value_form_limit_code_propagates_too_and_that_is_the_divergence`).
Deliberately **not** seeding a corpus vector — go held the limit codes out of the frozen corpus for
exactly this reason, and a vector minted from one seat's discriminator answers a false red to a
conformant peer holding the other, the same trap `REG-DISPATCH-CONFIG-REFUSED-1` row 8 sat in.

### What we need

A ruling on what an evaluation limit **is**. The two candidates:

1. A limit is a `compute/error` like any other, and the carve-out is by **code** — in which case
   say so, and say that a stored literal carrying a limit code aborts a contained position, because
   that is the consequence and it should not be discovered.
2. A limit is **not** an error-as-value at all — it is the evaluation refusing to continue, and
   therefore not expressible in the value language. Then the discriminator is structural, no
   literal can forge it, and the §9.1 code table needs a line saying these three codes never appear
   as a *value*.

We prefer (2): it is the only one under which the rule cannot be spelled by a caller, and it makes
the carve-out derivable rather than enumerated. But it is a change to what `compute/error` means at
the top level (§7.2's F10 return currently carries `budget_exhausted` as a value), so it is arch's,
not ours.

### The ruling (arch §8.4 / `ROUTING-2026-08-21-h` §5.1) — **(1), and (2) is refuted**

**The value form exists because the spec mandates its creation**, which is the part we asked for and
did not have: §7.3 requires that budget exhaustion during reactive re-evaluation *"writes a
`compute/error` to the `result_path`."* A downstream `compute/lookup/tree` therefore reads a
value-form `budget_exhausted` produced by a conformant peer doing exactly what §7.3 says. It cannot
be legislated away, so (2) is not available. With *both-contain* refuted for `budget_exhausted` by
§8.1, the only provenance-symmetric survivor is **both short-circuit, keyed on the code** — rust's
*"keyed on the CODE, never the variant"* adopted verbatim. **The residual we flagged is ruled to be
correct and not a hole:** §2.4 makes the stored and minted errors the same materialized entity
(content-addressed over `code` alone), so distinguishing them would require the evaluator to know
something the boundary cannot express, and an author could already halt an expression by placing an
error in a consumed position.

**And the ruling moved a row at this seat that the ruling itself says it did not.** §8 records
*"`entity-core-rust` and `entity-core-py` short-circuit `budget_exhausted` and `cascade_limit` and
**contain** `depth_exceeded`"*, §5.3 says *"your `depth_exceeded` containment stands. Nothing owed,"*
and go's `2026-08-22-compute-v327-*` relayed both. **py short-circuited all three** —
`_EVAL_LIMIT_CODES` at `f09ae70`, which this filing's own second paragraph states plainly. Adopted
here at `depth_exceeded` → contain, keyed on the code, both arms; CV-9a/CV-9c-shaped rows plus the
value-form-depth row and the fold-recovery row, all four mutation-verified RED beforehand
(`tests/integration/test_compute_v327_closure_result_positions.py`). See `AGENTS.md`, *"a routed
report's claims about our repo are hearsay"* — third subject: not our architecture, not our coverage,
but **a ruling's claim about our behaviour, in the flattering direction.**

---

## SA-PY-24 — `EXTENSION-REGISTRY` §4.3 vs §5: `set-resolver-config` writes `pinned_bindings`, which §5 gives its own capability — and a pin outranks everything §4.3 protects

**Status:** ✅ **RULED 2026-08-20 in our shape — option 1, `EXTENSION-REGISTRY` v1.19** (arch
`9cffb14`; cohort row **R-16**) · **Filed:** 2026-08-19 ·
**Found while:** implementing §4.3 and checking the new operation against §5's capability table
**Spec:** `extensions/EXTENSION-REGISTRY.md` §4.3, §5, §4.1 step 1 / §4.1.1 / §4.1.2 · **Read at:**
arch `05faaa5`; `entity-core-go` `5655494`

### The ruling

§4.3 `[MUST, v1.19]`: *"a write that changes `pinned_bindings` additionally requires
`system/capability/registry-pin` … `set-resolver-config` MUST therefore **diff `pinned_bindings`
against the stored config** and, when they differ, require **both** … absent the latter, refuse
`403 not_entitled` and write nothing. A write that leaves the pin list byte-identical needs only
`registry-configure`."* Option 1 verbatim, including the delta-versus-whole-config distinction we
flagged (validation is whole-config; **authorization** is the delta). §5's `registry-pin` row now
names this clause as its enforcement point rather than a bare tree-edit.

**Adopted here:** `_handle_set_resolver_config` + `_pinned_bindings_differ`
(`packages/entity-handlers/src/entity_handlers/registry.py`), with the check placed **before** the
disclosure filter — an authorization verdict and a policy verdict are different kinds, and telling
an unauthorized caller to set `acknowledge_name_disclosure` invites a retry no acknowledgement can
authorize. Rows:
`test_registry_name_privacy.py::TestSetResolverConfigPinDeltaRequiresPinCap` (seven, including the
teeth control, the byte-identical arm, and **removal** — §5 says *"add **or remove**"*, and a check
written as *"does the submitted config carry pins"* passes every other row while letting the weaker
grant delete the operator's pins).

**One thing the ruling did NOT settle, and it is the reason the wire row is absent** — see the
`registry-pin` **encoding** note below.

### The gap

§5's capability table separates two caps over one entity:

| Cap | Purpose | Operation(s) |
|---|---|---|
| `system/capability/registry-configure` | who may edit the resolver-config | the two §4.3 operations |
| `system/capability/registry-pin` | **who may add or remove pins** | tree-edit `resolver-config.pinned_bindings` |

**§4.3's `set-resolver-config` is gated by `registry-configure` alone and stores the whole config,
`pinned_bindings` included.** So a holder of `registry-configure` now mints pins, and §5 says that
is a different capability.

**The direction is the wrong one.** A pin is not a lesser power than a config edit — §4.1 step 1
returns a synthesized pin **before** the step-2 dispatch filter and before any chain entry is
consulted, so a pin bypasses the §4.1 step 2 name-disclosure control that §4.3 exists to enforce,
**and** the §6a.9.1 resolver ceiling (arch's own §5 note: *"a pin is the user's own assertion, not
a backend's answer"*). A `registry-configure` holder who cannot make `did-web` eligible for
`alice` without an acknowledgement can pin `alice` to a peer of their choosing with no
acknowledgement, no signature, and no expiry.

Verified against both implementations: go's `handleSetResolverConfig` (`5655494`) validates
disclosure and stores the submitted entity verbatim, with no pin-delta check; ours does the same,
deliberately (see below).

### The half that generalizes

**The separation was never enforceable at any layer, and §4.3 is the first place it could be.**
Before §4.3 both caps were declared as bare **tree-writes against the same content-addressed
entity** — and an entity is written whole, so no peer could ever have distinguished *"edits pins"*
from *"edits config"*. §4.3 did not create the gap; it made it visible, and it created the first
surface at which the distinction can be checked (an authorization check on the `pinned_bindings`
delta) or honestly withdrawn.

**This is the third instance of `registry-configure`'s own defect class in one table** —
`registry-manage-issuer-policy` (fixed at §6a.9.2), `registry-configure` (fixed at §4.3), and now
`registry-pin`, which still reads *"tree-edit `resolver-config.pinned_bindings`."* The census is
cheap and worth running corpus-wide: **any capability whose "operations" column is a bare
tree-write is an unenforceable gate**, because a raw write cannot refuse selectively, cannot carry
a qualifier, and cannot be told apart from any other write to the same entity.

### The ask

Rule one of:

1. **`set-resolver-config` MUST additionally require `registry-pin` when the submitted config's
   `pinned_bindings` differ from the stored ones.** Note this is the one place a **delta** is
   load-bearing, and it does not contradict *"validate the whole config, not the delta"* — that
   rule is about validation, this is about authorization.
2. **Withdraw `registry-pin`** and state that `registry-configure` covers pins, with §5's table
   updated so the corpus stops implying a separation no peer implements.

Either is fine; the current text is the one combination that is not, because it names a capability
that nothing can enforce while the thing it gates outranks everything else in the section.

### What we did meanwhile, and the part worth keeping

**Nothing behavioural, deliberately.** Inventing the delta check locally would have refused a client
that `entity-core-go` accepted — a cross-impl divergence manufactured out of a spec gap, which is
the thing this file exists to prevent. The gap was pinned as *behaviour* instead
(`TestSetResolverConfigAlsoWritesThePins`), whose second row demonstrated the escalation end to end:
one peer, one config, a bare name `chain_exhausted` and the pinned name resolving anyway. **That row
survives the ruling unchanged** — it is why the gate exists, not why the gate was missing — and the
class it now sits in is the gate.

### The residue: `registry-pin`'s capability ENCODING — ✅ **RULED 2026-08-20 as R-27**

**Ruled the same day it was raised** (arch `08841d8`,
`PROPOSAL-REGISTRY-PIN-AUTHORITY-CAPABILITY-ENCODING`, DRAFT — the §4.3/§5 fold is owed by arch and
the ruling is in force meanwhile). Option 1: **pin authority is authority over the non-dispatchable
operation `pin-bindings`.** Four clauses, and our state on each:

| # | Clause | py |
|---|---|---|
| 1 | `registry-pin` = authority to invoke `pin-bindings` on the registry handler | already matched — `_OP_PIN_BINDINGS` |
| 2 | `pin-bindings` **MUST NOT be dispatchable** | already true (falls through to `404 unknown_operation`); **now pinned** by `test_pin_bindings_is_not_dispatchable` |
| 3 | pin-delta on the **bytes**, `403 not_entitled`, nothing written | already true; **now pinned** against the field-drop class — see below |
| 4 | **capability checks precede config validation** | already true; **the clause arch flagged as the open question at this seat** — confirmed, and pinned twice |

**The derivation is not ours and is stronger than ours.** We argued the operation axis because *"a
resource-path split discriminates nothing here — `pinned_bindings` is a field inside an entity
`registry-configure` already covers."* Arch derives it from **V7**: a grant scopes on path-scope and
id-scope only, and **the path axis is explicitly non-portable** (*"peers that diverge remain
conformant"* on path locations), so the operation name is the **sole portable discriminator** —
true regardless of this entity's shape. Arch cites the three seats' independent agreement **last and
labelled as corroboration** (L18), with the operative test stated: *if all three had chosen a
resource path, would the argument change?* It would not.

**Clause 4 is the one to carry, because we had the right code for a weaker reason.** We ordered
authorize-before-validate on a *kinds* argument (an authz verdict and a policy verdict are different
things, and telling an unauthorized caller to set `acknowledge_name_disclosure` invites a retry no
acknowledgement can authorize). The ruling's second reason is an **information-disclosure control**:
§4.3's violation response is deliberately verbose — *"every violation, not the first"* — so
validating first hands a **config-shaped disclosure to a caller with no authority to change
anything**. Same code, materially different weight, and *our* reason would not have survived a
refactor that hoisted the violation computation. Pinned by
`test_the_refusal_leaks_no_violation_list_to_an_unauthorized_caller`, which asserts the **body**
rather than the status, because a peer can answer `not_entitled` and still attach the list it
computed.

**Clause 3's byte rule, and a claim about us we checked rather than accepted.** `entity-core-rust`
found `entity-core-go`'s compare was **fail-open**: a typed-struct decode drops any §4.2
forward-compat key a pin carries, so a config adding or stripping one read as *"no change"* and
rewrote the pins under `registry-configure` alone (go `f44ed4d`). Arch's §5 records that *"py decodes
to a native mapping and had no field-drop."* **That is a claim about our repo, so it is verified in
our tree** — a sibling reading us from outside can be right about the defect and wrong about our
shape, and this is the cheap direction to check.
It holds. `test_the_delta_survives_an_unmodelled_key_on_a_pin` proves it against the handler with a
read-back assertion, so the row cannot pass by the key having never been stored in the first place.
*(Note what our comparison is: the **canonical encoding of the decoded pins** — the same encoder that
fixes the stored entity's hash — so "equal" means "the stored pins' bytes would not move," which is
the property §4.3 protects.)*

**And row 8 came off the bench.** The wire row was deferred last cycle *because* this was unruled;
the reason is now discharged and `entity-core-go` landed it (`2e8b9f8`), minting configure-only and
configure+pin child caps in the ruled encoding. **A deferral with a stated retirement condition
actually retired**, one cycle later — which is the half of a deferral nobody usually gets to record.

<details><summary>The residue as originally filed (2026-08-20, pre-ruling)</summary>

The *behaviour* is ruled; **how a capability expresses "pin authority" is not.** §5 names
`registry-pin` descriptively and no rule fixes an encoding, so each seat must choose one. go models
it as authority over a distinguished operation `pin-bindings`; we match that exactly, on the same
axis this handler already uses for the same shape of split (`registry-issue-binding` →
`approve-request`/`deny-request`, §6a.9.3), and a resource-path split would discriminate nothing
anyway — `pinned_bindings` is a *field inside* an entity `registry-configure` already grants
whole-entity authority over.

**Matching is not converging, and the distinction is the point.** Two seats picking the same
encoding is two seats not making the vector worse; it is not a ruling, and it must not be recorded
as one. The consequence is concrete: `REG-DISPATCH-CONFIG-REFUSED-1` **row 8 cannot go on the
wire**, because the shared harness drives all three peers and a row minting one seat's encoding
would answer `403 not_entitled` to a **conformant** peer that checks another — a false red rather
than a finding. go routed exactly this as spec-issue `2026-08-20-a` and deferred the wire row; we
concur, hold the behaviour in-tree with teeth, and add nothing to the wire until it rules.

</details>

---

## SA-PY-23 — `EXTENSION-REGISTRY` §4.1 step 2: *"a pattern that matches unscoped names"* is never defined, and go and py classify `*.*` differently

**Status:** ✅ **RULED 2026-08-20 — a grammar, and it is neither seat's** (arch `9cffb14`,
`EXTENSION-REGISTRY` **v1.19** §4.1b + §4.1b.1; cohort row **R-15**) · **Filed:** 2026-08-19 ·
**Found while:** implementing the v1.17/v1.18
write-time MUST and diffing our classifier against `entity-core-go` `5655494`
**Spec:** `extensions/EXTENSION-REGISTRY.md` §4.1 step 2, §4.1a, **§4.1b/§4.1b.1** · **Read at:**
arch `05faaa5` → `b254845`

### The ruling — §4.1b, four conditions, and an enumerated suffix list

A pattern is **NARROW iff** at least one holds: **(a)** it contains no `*`; **(b)** it contains a
literal `@`; **(c)** its literal head *before the first `*`* ends in `:`; **(d)** it ends in an
**enumerated** typed suffix (§4.1b.1 — today exactly `.eth`) with no `*` after it. Otherwise
**BROAD** — equivalently, *broad means the pattern can match at least one bare name.*

**Neither seat's classifier was the answer, and the ask's own proposed wording was wrong.** We
asked for *"an `@`, a `:` scheme prefix, or a dotted literal suffix the wildcard cannot reach
into"* — go's rule, which we had already adopted. The ruling refuses the third clause and says why:
***"any literal at all" is not the line.*** A dotted literal suffix narrows almost nothing, because
dotted **bare** names are ordinary here (`billslab.com` is a legal local name, §6a) — so `*.lab`
routes every `*.lab` name a user types to a third party while looking scoped. The line is *does the
literal identify an authority or a naming system*, which is why the suffix set is **enumerated**,
grows **only by spec revision** `[MUST]`, and makes an unrecognized suffix **broad**. Admitting a
suffix is a privacy decision, not a pattern-shape inference.

**Two of our answers moved, in opposite directions:**

| Pattern | py before | Ruled | Why |
|---|---|---|---|
| `*.lab` | narrow | **BROAD** | `.lab` is not enumerated — the security-relevant correction |
| `a.b`, `alice`, `""` | broad | **NARROW** | rule (a): no `*` ⇒ exactly one name; we had no rule (a) at all |
| `*.*`, `*.e*` | broad | broad | we had already moved here — see below |

**Adopted here:** `_pattern_reaches_unscoped_name` + `ENUMERATED_TYPED_SUFFIXES`
(`packages/entity-handlers/src/entity_handlers/registry.py`), rewritten to the four-rule form.
Rows: `test_registry_name_privacy.py::TestUnscopedReach` (unit, including
`test_the_rows_the_v1_19_ruling_moved` and a row pinning the suffix tuple at exactly `.eth`) and
`::TestTheClassifierOnTheWriteSurface` (the five wire rows go's `v15` row 7 drives, each holding the
chain constant so the pattern is the only discriminator — because a correct classifier called from
nowhere passes every row a-f, this repo's fourth validator-versus-consumer instance).

### The lesson we take, which is not the one we expected

We had already moved `*.*` and `*.e*` to broad ahead of the grammar, on §4.1's asymmetry argument,
and the ruling agrees. **That made it easy to miss that we were right about the answers and wrong
about the rule** — and it is the rule that decides `*.lab`, the one row where our reading leaked.
*Nobody re-reads the reasoning behind a conclusion that landed* is already in `AGENTS.md` from
SA-PY-21 Q1, where being right about the conclusion cost the reviewing seat a real argument. Here
it cost a live disclosure hole that survived our own move to the conservative side.

### The gap

The MUST is violated by *"naming such a kind in **any rule whose pattern matches unscoped
names**."* **No definition of "unscoped name" appears as a predicate** — the section gives one
contrast (`alice@example.org` is scoped) and §4.1a gives five example patterns. Every
implementation must therefore derive a classifier, and it decides a **refusal**: whether
`set-resolver-config` returns `200` or `403`.

Two derivations exist in the cohort today, and they are both defensible:

| Pattern | `entity-core-go` `5655494` | `entity-core-py` (as filed) |
|---|---|---|
| `*`, `alice`, `a*e` | broad | broad |
| `*.eth`, `*@*.*`, `did:web:*` | narrow | narrow |
| **`*.*`** | **broad** | **narrow** |
| **`a.b`, `alice.eth`** (literal, no star) | **broad** | **narrow** |
| **`*.e*`** | **broad** | **narrow** |

go's rule: narrow iff `@` present, or `:` present, or `*.<literal-with-no-star>`. Ours was:
narrow iff a literal `.`/`@`/`:` survives deleting the stars — sound under the closed grammar,
because every name a pattern matches carries all of the pattern's literal bytes in order, so
a literal `.` means every match is dotted.

**§4.1a's default list cannot discriminate them** — all five of its non-catch-all rows classify
identically under both readings, and the catch-all classifies broad under both. This is the
fourth time in this repo that the spec's own example set has been grammar-identical under every
candidate reading (SA-PY-11, -12, -14, this), and it is the shape the ratified law names: *when a
spec gives one example for a field, assume it was chosen to be readable, not to discriminate.*

### What we did, and why we moved off our own reading

**Adopted go's classification** — the strictly larger broad-set (ours is a subset of theirs, so
this is the conjunction, not a coin-flip). The deciding argument is §4.1's own asymmetry, the one
arch used to settle Q1: a false positive is a **visible edit with a documented override**
(`acknowledge_name_disclosure`), and a false negative is silent, irreversible disclosure. `*.*`
pins **no authority at all** — its suffix is a star — so a config routing every dotted name to
`dns-txt` leaks `my.private.handle` and every dotted typo, which is precisely the harm §4.1 states.

**`a.b` is the residue and we would still argue about it.** A bare literal names exactly one
name, so no *class* of bare names leaks; refusing it is a false positive with no compensating
safety. We take it anyway rather than hold a third position.

### The ask *(as filed — the ruling took the first half and refused the second, see above)*

Define "unscoped name" as a **predicate on the pattern**, not by example — one sentence in §4.1
step 2 would do it, e.g. *a pattern is scoped iff it forces every matching name to carry an
authority the rule or the user has named: an `@`, a `:` scheme prefix, or a dotted literal suffix
the wildcard cannot reach into.* Whichever rule is chosen, `REG-DISPATCH-CONFIG-REFUSED-1` needs
a `*.*` row: without one, two conformant peers disagree on a refusal and the check is blind to it —
the same blindness that made `REG-DISPATCH-CATCHALL-LOCAL-1` unable to settle kind-scoped.

*(Both halves landed: §4.1b is the predicate, and row 7 carries `*.*` plus the four other patterns
the readings split on. The proposed wording's third clause was the part that was wrong.)*

---

## SA-PY-22 — `EXTENSION-REGISTRY` §4.1 step 2 / §16: *"normalized at load"* does not say what normalization touches — and the MUST it serves has one implementer and no vector

**Status:** ✅ **DISSOLVED 2026-08-19 — and our instinct is now the rule at every configuration
surface** (arch `3dd5800`, REGISTRY **v1.17**; `ROUTING-2026-08-19-i` §4.4) · **Filed:** 2026-08-19
· **Found while:** landing the v1.16 ceiling ruling and re-reading our own §4.1 loader against it

### The ruling

With load-time normalization withdrawn there is nothing to rewrite, so the ambiguity dissolves
rather than being decided. What arch took from it is the general rule, stated once: **a resolver
MUST NOT rewrite stored configuration as a side effect of reading it.** Our reading of §6a.9.1's
*"a use bound, not a re-issue"* as the general principle — and implementing view-narrowing rather
than assuming — is recorded as the right call. Enforcement point here:
`test_the_stored_config_is_not_rewritten_by_being_read`, which compares the **address**, not the
fields, because a rewrite preserving every field still moves the hash.

The second half of the filing — *the privacy MUST has one implementer and no vector* — was
confirmed and answered: `REG-DISPATCH-CONFIG-REFUSED-1` is now a declared `validate-peer` check
with six rows, built in go at `5655494` and here at this commit.
**Spec:** `extensions/EXTENSION-REGISTRY.md` §4.1 step 2, §16 (`REG-DISPATCH-CATCHALL-LOCAL-1`)
· **Read at:** arch `fc27873`

### The gap

`REG-DISPATCH-CATCHALL-LOCAL-1` says a violating resolver-config *"MUST be refused or normalized
at load."* **Normalization has two shapes and the spec does not choose:**

* **narrow the in-memory view** — the stored `system/registry/resolver-config` entity is untouched,
  the operator's bytes read back exactly as written, and the offending rows are simply not honored;
* **rewrite the stored entity** — the tree now holds a config the operator did not write, and the
  config's content hash has moved.

They are **cross-impl observable** on the first `tree:get` after load, and on any hash taken over
the config. This is not a style question for the same reason the ceiling was not: it is the
difference between a *use* bound and a *re-issue*.

### Why we think the corpus has already decided it

§6a.9.1 v1.16 rules the resolver ceiling *"computed at resolution and never written back into the
binding… the binding's content hash is unchanged; this is a use bound, not a re-issue."* One
section over, the same peer is invited to rewrite a different content-addressed configuration
entity on the operator's behalf. **We read the ceiling's rule as the general one** and implement
view-narrowing — but it is a reading, and the last time this repo carried a reading of §4.1 step 2
without naming it, an oracle had to find it (SA-PY-17).

### The finding underneath it, which is the reason this is filed rather than assumed

**§4.1 step 2's MUST — *"the primary privacy mechanism"* — appears to have exactly one
implementation in the core tier, and no wire vector.** Exhaustive named searches: go `ca53e2a`,
all four `BackendKind{DNSTXT,WellKnownURL,DIDWeb,ConsensusAnchored}` constants plus the literal
`dns-txt` across non-`_test.go` files → four declarations, one validator fixture, nothing in
`ext/registry`; rust `e6fb500`, the same four literals plus `name_transmitting` across `*.rs` →
tests, a doc comment, and a §6a.10 note. Both implement the **eligibility union** (step 2's
filter); neither implements the **configuration** MUST. And go's harness declares `v1`–`v15` with
no `REG-DISPATCH-CATCHALL-LOCAL-1`.

So the seat that filed SA-PY-21 is the only seat the answer binds, which is precisely how a single
reading becomes the cohort's default without anyone choosing it.

### The ask

1. Say which shape *"normalized at load"* is — and if it is view-narrowing, say so in the same
   words §6a.9.1 uses, so the two rules are visibly one rule.
2. Build `REG-DISPATCH-CATCHALL-LOCAL-1`, or say it is deferred. Its stated observable (*"the
   absence of a request"*) **cannot discriminate SA-PY-21 Q1's two readings** — a kind absent from
   the chain transmits nothing either way — so a ruling on Q1 needs a config-read-back row or it is
   unenforceable.

### What we do meanwhile

`_normalize_config_for_name_privacy` narrows the **loaded view** only; the stored entity is never
rewritten. Routed in `docs/status/ROUTING-2026-08-19-b-*`.

---

## SA-PY-21 — `EXTENSION-REGISTRY` §4.1 step 2 v1.14: the widened privacy MUST has an unstated scope, and an operator `MAY` no field can express

**Status:** ✅ **RULED 2026-08-19 — Q1 against us, Q2 our recommendation plus a surface we did not
propose** (arch `3dd5800` + `05faaa5`, REGISTRY **v1.17/v1.18**) · **Filed:** 2026-08-19 ·
**Found while:** implementing the v1.14 widened MUST (`REG-DISPATCH-CATCHALL-LOCAL-1`)

### The rulings, and the arguments — because neither is the one we argued

**Q1 — kind-scoped `[MUST, v1.17]`.** We implemented chain-scoped and were ruled against. The
deciding argument is **monotonicity under extension**: the MUST binds a *distribution*, and under
chain-scoping *"this shipped config is safe"* is not a property of the shipped artifact — it is a
property of the artifact paired with whatever a downstream operator later adds to
`resolver_chain`, which the distribution cannot evaluate, cannot re-review, and (§1's bootstrap
model) cannot reach again. **You cannot hold a party to a property they are structurally unable
to evaluate.** Kind-scoped makes validity a function of `name_format_dispatch` alone, so a
reviewed artifact stays reviewed.

**The argument *we* sent was explicitly recorded as not the justification**, and that is the part
worth carrying. We routed the "latent configuration / arms silently" case (see the block below);
arch's v1.18 note answers it: *"it does not arm silently — the paragraph binds the configuration
as a whole, so adding that chain entry is itself a write the §4.3 check evaluates, and a
chain-scoped implementation would refuse it at that moment."* The hole we described is closed by
whole-config validation under **either** reading. Being right about the conclusion is not being
right about the reason, and the reason is what the next reader inherits.

**Q2 — the MUST binds the write, not the load `[MUST, v1.17]`**, which is our recommendation's
shape with one addition we did not propose: *never refuse to start*. We had framed the choice as
"withdraw the `MAY`" vs "publication-time MUST" vs "provenance field"; arch kept the `MAY` alive
by moving enforcement to an **operation** (§4.3) where an identified, capability-gated actor is
present, which is a fourth option we did not see — and the one that makes the `MAY` expressible
without a forgeable field. The provenance field we argued against was declined for our reason.

**Landed here** at this commit: the load-time normalizer is deleted, the check moved to
`set-resolver-config`, kind-scoped, with all six `REG-DISPATCH-CONFIG-REFUSED-1` rows and the
load-side surfacing rows in `tests/integration/test_registry_name_privacy.py`.
**Spec:** `extensions/EXTENSION-REGISTRY.md` §4.1 step 2, §11.1 · **Read at:** arch `c984f93`

### What is being implemented

*"A distribution's shipped `system/registry/resolver-config` MUST NOT make a name-transmitting
backend eligible for an unscoped name `[MUST, v1.14]`,"* with two doors (a rule whose pattern
matches unscoped names names the kind; an absent/empty `name_format_dispatch` while the kind
sits in the chain), and §11.1's *"MUST be refused or normalized at load."* Built here as
load-time normalization — narrow the offending rows, and under door B drop the chain entries,
since there is no row to narrow and synthesizing a scoping rule would be inventing the
operator's policy.

### Question 1 — is eligibility chain-scoped or kind-scoped?

The vector binds a config that *"makes a backend **eligible** for an unscoped name,"* and
`eligible_kinds` is defined over **kinds**, with no reference to the chain. Door B's own
sentence, one line later, scopes itself *"while such a kind sits in the `resolver_chain`."*
The two readings differ on exactly one configuration: **a broad rule naming a kind the chain
does not carry.**

That configuration is not hypothetical — two of this repo's own dispatch-filter fixtures name
`did-web` in a catch-all with **no** `did-web` chain entry, using it purely as an eligibility
probe. Under the kind-scoped reading the loader silently rewrites those rows and they stop
measuring what they say they measure.

**We take the chain-scoped reading**, because door B is the only place the spec states a scope
and because the harm the section names is *consultation*, which cannot occur for a kind nothing
consults. Recorded rather than settled locally: it is cross-impl observable (whether the loader
mutates the config), and the last time this repo let one edit carry two edge cases without
arguing both, it took an oracle failure and a correction to notice (SA-PY-17).

> **The argument against our own reading, added 2026-08-19 — we did not have it when we filed,
> and it is the better one.** A catch-all naming `did-web` with no `did-web` chain entry transmits
> nothing *today*, and the config is **durable data**. The day an operator adds a `did-web`
> backend — a routine act, in a different part of the document, touching nothing the MUST talks
> about — the pre-existing row makes it eligible for every bare name, silently. §4.1 frames the
> harm as *irreversible disclosure*; the kind-scoped reading disarms the landmine when the config
> is written rather than when it detonates. What still argues for chain-scoped is that narrowing a
> row for a kind the chain does not carry **destroys operator intent that has no other place to
> live** — and that cost largely disappears if SA-PY-22 rules normalization to be view-narrowing,
> since the operator's bytes then survive and are simply not honored until the chain carries the
> kind. **Q1's cost depends on SA-PY-22's answer, so they should be read together.**

> **And the existing vector cannot settle it.** `REG-DISPATCH-CATCHALL-LOCAL-1`'s stated observable
> is *"the absence of a request"* at the third-party endpoint — but a kind absent from the chain is
> never consulted, so it transmits nothing under **either** reading. The distinguishing
> configuration (a name-transmitting kind named in a broad rule, with no chain entry of that kind)
> is invisible to the instrument. This is SA-PY-17's law with a **vector** as the subject: whichever
> way Q1 is ruled, it needs a row that reads the config back, or the ruling is unenforceable.

### Question 2 — where does the operator's `MAY` live?

§4.1 step 2 says *"an operator MAY override this on their own peer; a distribution MUST NOT
ship it."* §11.1 says the resolver refuses or normalizes **at load**. A resolver that normalizes
at load has no way to honor the override, and there is no field that distinguishes *"a
distribution shipped this"* from *"the operator wrote it deliberately."* The two sentences
cannot both hold as written.

Declaring a local opt-in field is the move we specifically do not make: it moves the
`system/registry/resolver-config` type's content hash for a name no other seat would read —
the type-census divergence §6a.9.3 names when it forbids publishing definitions for
`approve-request`/`deny-request`. Same reasoning as SA-PY-15, which is still open.

### The ask

1. Scope the widened MUST explicitly — chain-scoped or kind-scoped — since it decides whether a
   conformant loader rewrites a config that cannot leak.
2. Either pin the site that carries the operator override (a field, a config flag, or an
   explicit "the override is out-of-band and load-time normalization is unconditional"), or
   withdraw the `MAY`. As written, an implementation that honors the `MAY` and one that
   normalizes unconditionally are both conformant and behave differently on the same bytes.

### What we do meanwhile

Normalize unconditionally at load, chain-scoped, and log a warning naming the kind and the
pattern. Failure direction is deliberate and follows `entity-browser-rust`'s `is_broad`: *a
pattern we cannot confidently classify is treated as broad, because calling a broad pattern
narrow is what leaks.* Pinned by `tests/integration/test_registry_name_privacy.py`, including a
row asserting the chain-scoped reading so it fails loudly if arch rules the other way.

---

## SA-PY-20 — `SDK-OPERATIONS` §11.6.1 step 3: a null `internal_scope` writes no grant, and a handler with no grant cannot be dispatched to

**Status:** 🔴 **OPEN** · **Filed:** 2026-08-18 · **Found while:** building §11.6
**Spec:** `specs/sdk/SDK-OPERATIONS.md` §11.6.1, §11.6.3 · `ENTITY-CORE-PROTOCOL` §6.2 ·
**Read at:** arch `cf6871e` · core-rust `a701e13`

### The gap

§11.6.1 step 3 writes the self-grant *"if `internal_scope` is non-null"*, and §11.6.3 says a
handler registered without one *"cannot call other handlers from its body."* Both sentences
describe **outbound** authority.

But V7 §6.2 makes the handler's own grant a **dispatch prerequisite** — this peer resolves
`system/capability/grants/{pattern}` before invoking any handler and fails closed with `403`
when it is missing, on both dispatch paths. So following step 3 literally produces a handler
that is declared in the tree, present in the dispatch index, discoverable through
`discover_handlers`, and answers **403 to every caller**. Registration succeeds and the handler
can never run — the failure mode §11.6.5's litmus test exists to rule out, arrived at from the
other side.

The grant is doing two jobs — *"this handler exists and is authorized to be invoked"* and
*"this is what it may call"* — and §11.6.1 conditions its existence on the second alone.

### The ask

Say whether registration writes a grant when `internal_scope` is null. If the answer is that
it does not, then §6.2's prerequisite needs an exemption for handlers registered this way, and
that exemption is the interesting half — it is a dispatch-time authorization rule, not an SDK
one.

### What we do meanwhile

Write an **empty** grant (`grants: []`) rather than none. That is the minimum-authority end of
the axis — the opposite of the wildcard §11.6.3 forbids — and it produces exactly the
behaviour §11.6.3 *describes*: dispatchable, authorizing no outbound call. Pinned by
`test_a_null_scope_handler_is_dispatchable_and_cannot_call_out`, which asserts **both** halves,
since a wildcard grant satisfies the first and no grant at all satisfies the second.

Note this peer's own bootstrap path does the opposite for built-in handlers —
`create_full_access_grant()` when no `max_scope` — which is why the "never a wildcard"
assertion is not idle.

---

## SA-PY-19 — `SDK-OPERATIONS` §11.6.1 vs §11.6.6: the collision check refuses the restart recovery §11.6.6 recommends

**Status:** 🔴 **OPEN** · **Filed:** 2026-08-18 · **Found while:** building §11.6 ·
**Affects `entity-core-rust` too**
**Spec:** `specs/sdk/SDK-OPERATIONS.md` §11.6.1, §11.6.6 · **Read at:** arch `cf6871e` ·
core-rust `a701e13`

### The contradiction

§11.6.1: *"Before any writes, `register_handler` MUST check whether a handler is already
registered at the pattern (**either in the dispatch index or the tree**). If so, return 409.
Silent overwrite is not permitted."*

§11.6.6, on peer restart with a persistent tree: *"Tree entries from prior dynamic
registrations may survive. The dispatch index is empty... The recommended approach:
applications re-register dynamic handlers on startup. `register_handler` **replays the tree
writes (idempotent if the entries already exist)**."*

Those are the same situation and two answers. After a restart the tree entry is exactly what
survives, so the collision check refuses precisely the call §11.6.6 recommends making — and it
refuses it with the one error a caller cannot act on, since there is no `unregister` for a
pattern whose handle died with the process.

**`entity-core-rust` has it in the same shape** (`bindings/sdk/src/register_handler.rs`: the
check reads both the location index and the registry), so this is a cohort reading of §11.6.1
rather than one seat's mistake.

### The ask

Rule which one binds. Three shapes are available and they are not equivalent: (a) the check is
dispatch-index-only, and a surviving tree entry is overwritten; (b) the check stays as written
and §11.6.6 gains an explicit `replace=true` or an unregister-by-pattern; (c) re-registration
is idempotent only when the surviving entities are **byte-identical** to the ones this spec
would write, which reads as the intent behind the word "replays" and is the only one that
cannot silently overwrite a *different* handler's declaration.

### What we do meanwhile

§11.6.1's is a `MUST` and §11.6.6's is *"the recommended approach"*, so the MUST wins: a
surviving tree entry produces `409 pattern_collision`. Pinned by
`test_a_tree_declaration_alone_also_collides`, which is written so it fails when the ruling
lands either way.

---

## SA-PY-18 — `SDK-OPERATIONS` §11.6: `HandlerSpec.description` reaches no entity, and `operations` is an array where the entity is a map

**Status:** 🔴 **OPEN** · **Filed:** 2026-08-18 · **Found while:** building §11.6
**Spec:** `specs/sdk/SDK-OPERATIONS.md` §11.6, §11.6.1 · `ENTITY-CORE-PROTOCOL` §3.7 ·
**Read at:** arch `cf6871e` · core-rust `a701e13`

### Two shape divergences between §11.6's `HandlerSpec` and the entities it writes

**1. `description` is declared and has nowhere to go.** §11.6 lists
`description: string? ; Human-readable, for discovery consumers`. §11.6.1 says the interface
entity *"Contains pattern, name, and operations"*, and `system/handler/interface` (V7 §3.7)
declares exactly those three fields. So the field offered **to discovery consumers** reaches
none of them: a caller supplies it and it is silently dropped.

This is the SA-PY-2 class — it fails silently. Nothing errors, the handler registers, and the
description simply is not there when someone reads the interface.

**2. `operations` is `[OperationSpec]` in §11.6 and a map in the entity.**
`system/handler/interface.operations` is `map_of system/handler/operation-spec`, keyed by
operation name, and `operation-spec` carries only `input_type` / `output_type` — no `name`. So
the SDK's array element must carry a name the entity type does not declare, and the SDK does
the projection. §11.6 never says `OperationSpec` has a `name`, which is the field that makes
the projection possible.

**Both seats reached the same answers independently** — `entity-core-rust`'s
`build_interface_entity` writes `{name, operations: map, pattern}` and drops `description`.
Two implementations agreeing is not a ruling (this repo has been wrong about that before), but
it does mean the fix is a documentation change rather than a behaviour change.

### The ask

Either give `description` a home — an optional field on `system/handler/interface`, which
§2.10 open types and `SPECIFICATION-FORMAT` §8.4 both permit — or delete it from `HandlerSpec`.
And state that `OperationSpec` carries a `name`, since the entity's map key comes from
somewhere.

### What we do meanwhile

Accept `description` and drop it, documented at the write site. **Not** smuggled in as an
open-type extra: §2.10 would preserve it, but it would move the interface entity's content hash
away from every other implementation's for the same spec, and `discover_handlers` reads this
entity across peers. Manufacturing a cross-impl hash divergence out of a spec gap makes the
divergence ours — the §6a.9.3 lesson.

---

## SA-PY-17 — `EXTENSION-REGISTRY` §4.1 step 2: the dispatch filter's two clauses answer two edge cases differently, and all three seats differ

**Status:** ✅ **RULED 2026-08-19 — EXCLUDE IN BOTH, and this filing's case-A argument is the
ruling's stated rationale** (arch `6378606`, spec `86643f8`, **REGISTRY 1.14**;
`ROUTING-2026-08-19-a`) · **Filed:** 2026-08-18, **revised the same day** · **Concurs with:**
core-go `docs/validation/spec-issues/2026-08-19-a-…` and core-rust's `ROUTING-2026-08-19`
**Spec:** `extensions/EXTENSION-REGISTRY.md` §4, §4.1, §4.1a · **Read at:** arch `cf6871e` ·
core-go `6ae71c4` · core-rust `b4b7456`

### The ruling

**Eligibility is a pure function of the name**, stated once as a function: the union of
`backend_kinds` over the rules whose pattern matches, **empty set when nothing matches**, and
an absent/empty list disables the filter. *"A kind reaches eligibility only by being named."*
So **both** edge cases exclude — the position this peer already held, arrived at as the
conjunction of go's and rust's exclusions.

**Nobody misread it and nobody won.** The paragraph answered one question twice, and the
per-backend sentence was a **category error rather than a wording problem**: rules name
`backend_kinds`, not backends, so *"a backend without an entry"* had no referent. It is deleted.
The catch-all sentence go and this peer both implemented as *"no filtering"* is deleted with it
— the catch-all is `*`, which matches every name, so no name can fall to it, and it is the most
**restrictive** row in §4.1a's list.

Three further defects were folded that nobody reported: the privacy MUST widened from *the
catch-all row* to *the configuration* (closing the omission door for good), the
`REG-DISPATCH-CATCHALL-LOCAL-1` vector retargeted from remoteness to name transmission, and the
schema's `<POSIX shell-glob>` declaration — *"that one word is the entire provenance of the `?`
question"* — removed.

**Landed here:** no behaviour change was owed (`c74f95e` had already landed case B before arch
read us at `23e77ff`). The v1.14 **widened MUST** was owed and is built —
`_normalize_config_for_name_privacy`, pinned by `tests/integration/test_registry_name_privacy.py`,
with the reading it rests on filed as SA-PY-21.

### Not the grammar — that is settled

`[REGISTRY 1.13]` closed the `name_format_dispatch[].pattern` **grammar**
(`REG-DISPATCH-GRAMMAR-1`) and all three impls agree. This is one paragraph over: how a
matched or unmatched name **narrows the chain**.

### The two clauses

> Backends **without** a `name_format_dispatch` entry default to "match all" (no filtering);
> backends **with** one are consulted **ONLY** when the pattern matches.

…against §4's *"eligible at the **union** of their `backend_kinds`"*, which is set-valued. Two
edge cases separate them, and every seat lands somewhere different:

| Edge case | `entity-core-go` | `entity-core-rust` | `entity-core-py` |
|---|---|---|---|
| **A** — kind named by **no** entry, another entry matches the name | excluded | consulted | **excluded** |
| **B** — kind named by an entry, **no** entry matches the name | consulted | excluded | **excluded** |

### Which is right

- **rust is right on the text.** Both clauses are literally in the paragraph and the
  per-backend reading satisfies both; go's *"if nothing matched, leave the chain unfiltered"*
  branch violates the second clause outright.
- **go is right on case A, and it is the stronger argument.** §4.1 step 2 calls this *"the
  primary privacy mechanism"* and §4.1a makes the catch-all a **MUST**: *"the catch-all MUST
  NOT name a backend whose consultation transmits the queried name,"* because *"the catch-all
  is the path every unscoped name takes."* Under rust's case A that MUST is **evadable by
  omitting a row** — a `dns-txt` backend named nowhere sees every bare name a user types, a
  larger disclosure than the one the rule forbids, reached by leaving a line out. A normative
  privacy rule that omission bypasses is not the intended reading.
- **Case B has the text and the privacy argument on the same side (rust's).** An operator who
  scopes `dns-txt` to `*@*.*` has said that a bare handle must not go there; consulting it for
  `alice` is the disclosure the row was written to prevent.

### What we do meanwhile

**Exclude in both cases** — the conjunction of the two seats' exclusions, not a vote. It is the
only position that satisfies both clauses *and* keeps §4.1a's MUST non-evadable, and it is
§4.1 step 4's own posture: *"fail-closed; no silent fallback."* The consequence is that a
non-empty dispatch list with **no catch-all row** resolves nothing, which is loud
(`chain_exhausted`) rather than silent, and makes shipping the catch-all the operator's
explicit act.

An **empty** list filters nothing; all three seats agree there and it is pinned as the control.

### Two corrections we owe on our own filing

1. **This peer was on rust's reading in both cases until 2026-08-18** — fully per-backend.
   Case A was a genuine privacy hole and changing it was right.
2. **Case B changed in the same commit on an argument that only covered case A.** The catch-all
   MUST argument says nothing about a backend the operator *did* scope. Corrected in a
   follow-up, and ratcheted into `AGENTS.md`: *an oracle failure that makes you change
   behaviour is a claim about the rows it names, not about the ones the same edit happens to
   touch.*

### And the oracle that started it has been withdrawn, for the right reason

`entity-core-go`'s `registry.v15_dispatch_grammar` discriminated match-vs-no-match by observing
`resolved` vs `chain_exhausted` — which **is** this filter question, not the grammar. It passed
go-on-go and failed a conformant rust peer, and they pulled it (`8d2f5ad`) with the ratchet
*"a wire check must not discriminate on an unruled or divergent semantic."* **No honest wire
vector for the grammar exists until §4.1 is ruled**, because the row that distinguishes the
grammar from `path.Match` is the *negative* match, and the negative match is the contested
case. Our grammar pin is therefore the unit rows; the end-to-end rows say in their own docstring
that they encode our filter reading too.

### The ask

Rule §4.1 step 2 as one item to all three seats. Either way something needs a companion fix:
if the union reading wins, the second clause needs scoping or withdrawing; if the per-backend
reading wins, the catch-all MUST needs a clause binding backends that appear in **no** rule,
or it stays omission-evadable.

---

## SA-PY-16 — `EXTENSION-HISTORY` §6.2: key 3's worked pair cannot reach key 3, and the order is still not total

**Status:** 🔴 **OPEN** · **Filed:** 2026-08-18 · **Found while:** implementing the §6.2
three-key tuple (`af50d55`)
**Spec:** `extensions/EXTENSION-HISTORY.md` §6.2 · **Read at:** arch `cf6871e`

### Finding 1 — the illustrative pair cannot exercise the key

§6.2 justifies key 3 with: *"two distinct patterns can agree on both (`a/*/c` and `a/b/*` are
each 2 literal segments at depth 3)."* The arithmetic is right and the pair is unusable,
because §6.2's own matcher is `matches_pattern` (`ENTITY-CORE-PROTOCOL` §5.4) and **§5.4 has
no mid-segment wildcard**. `a/*/c` is therefore an *exact* pattern matching the literal string
`a/*/c` and nothing else. The two patterns tie on keys 1-2 and can never both match one path,
so no config selection ever compares them.

This matters because the obvious vector is the spec's pair, and it **passes for the wrong
reason** — only one config matches, so the selection is trivially deterministic and key 3
never runs. We found it by writing `HIST-CONFIG-SPECIFICITY-1` and watching it stay green
against an implementation with no key 3 at all.

A pair that *is* reachable: `*/a` (canonicalizes to `/*/a`) and `*` (canonicalizes to
`/{local}/*`) are each 1 literal segment at depth 2 and both match `/{local}/a`. That is what
our vector drives, with the unreachability of the spec's pair pinned beside it as a control.

### Finding 2 — three keys do not make the order total

§6.2 states key 3 *"makes the order total, which keys 1-2 are not."* It does not. Two configs
stored under different `{name}`s may carry the **same** `pattern`, in which case all three
keys tie and enumeration decides again — the exact defect the key was added to close, one
level down. `EXTENSION-REVISION` §5.1 closes precisely this residue with a fourth key on the
config's `{name}`, in a ruling issued the same day.

### The ask

Correct the illustrative pair to one §5.4 can co-match, and either add REVISION's `{name}`
key or state that identical patterns under distinct names are out of scope and why.

### What we do meanwhile

Implement exactly three keys, because a fourth key no other seat implements is the divergence
the ruling exists to close. The residue is recorded in `_config_order_key`'s docstring so the
next reader does not re-derive it as a bug.

---

## SA-PY-15 — `EXTENSION-REGISTRY` §6a.9.1: the resolver's ceiling is mandated with no site to carry it

**Status:** ✅ **RULED 2026-08-19 — the site is ours, adopted verbatim** (arch `d3752ca`,
**REGISTRY 1.16**; `ROUTING-2026-08-19-d` §3/§6.2) · **Filed:** 2026-08-18 ·
**Routed:** `ROUTING-2026-08-18-f` §5 · **Found while:** implementing the v1.11 TTL
ceiling (`c65bfe2`)
**Spec:** `extensions/EXTENSION-REGISTRY.md` §4, §6a.9.1 · **Read at:** arch `cf6871e`,
re-checked at `c984f93`, ruled at `d3752ca`

### The ruling

*"The ceiling is declared at `resolver_chain[].hints.max_ttl` (ms) `[MUST, v1.16]`"* — our
suggested site, on our stated reasoning (`hints` is §4's declared backend-scoped slot, already
carries `neg_ttl`, so pinning the key costs no change to `resolver-config`'s type hash), and
**per chain entry**, which the ruling makes the point rather than an accident: *"a registry you
operate does not deserve the same number as one you barely trust."* Two further arms ratified
with it — `max_ttl: 0` is **undeclared** (our diagnostic argument verbatim), and a binding with
**no** `ttl` takes `local_max` (rust's shape; ours was wrong — see SA-PY-15's fallout below).
Arch's own framing of the class is **L17**, credited to this filing: *a `[MUST when present]`
with no declared config site and no conformance vector is a rule two conformant peers cannot
both implement.* Four seats had put this number in **three** places.

> **The process fact, kept because it is the more useful half.** This entry was **dropped in
> handling, not decided** — arch's tree carried **zero** occurrences of `SA-PY-15` while citing
> SA-PY-14 and SA-PY-17 five times each, and the board was declared closed over it **twice**.
> It reached arch only inside `entity-core-go`'s cohort sweep. Arch's fix is
> `docs/COHORT-OPEN-ITEMS.md`, one reconciled ledger where *"board closed"* means zero open on
> the shared view and only an owner's in-tree confirmation closes a row. **The rule that caught
> it here was the cheap one: grep the other tree for your own identifier** — a sibling's summary
> of your board is a claim about your filings, checked the same way as a claim about your code.

### What it cost us to be right about the site and wrong about the arm

Being the seat whose site was ratified did **not** make our implementation conformant. The same
`c65bfe2` that put the ceiling on `hints` guarded the clamp with `isinstance(ttl, int)`, so a
sticky binding — the shape `bind` actually mints — got **no ceiling at all**, and that failed
go's new `v4c_ttl_resolver_ceiling` row (d) on a live peer against a green 3820-test tree. Fixed
by `_effective_lifetime` (three arms, one function, both call sites). See the ratchet entry in
`AGENTS.md`.

### The gap

v1.11 makes the resolver-side ceiling *"the half that protects the consumer"* and specifies
its semantics precisely — `min(binding.ttl, local_max)`, computed at resolution, never written
back. It does not say **where `local_max` lives**. §4's `resolver-config` schema declares
`resolver_chain[]`, `pinned_bindings` and `name_format_dispatch`, and no ceiling field
anywhere. So the one number the security property depends on has no declared home.

This is not a cosmetic omission on a `MAY`. The ruling is a `[MUST when present]`: an
implementation that declares the field somewhere and one that reads it from a deployment doc
are both conformant and cannot be configured by the same operator artifact — and
`entity-browser-rust`'s upheld reasoning (*"a ceiling read at fetch time applies on a cold
boot and silently does not on a warm one; a control present on one boot path and absent on the
other is worse than absent"*) is an argument that the site must be **durable config**, which
makes it a shape question, not a taste one.

### Why we did not just declare a field

Adding `max_ttl` to `system/registry/resolver-config` moves that type's content hash for a
field name no other seat would read — the cross-impl type-census divergence §6a.9.3 names when
it forbids publishing type definitions for `approve-request` / `deny-request`: *"publishing a
definition for one would manufacture a cross-impl type-census divergence out of a spec gap,
making the divergence the publisher's."*

### The ask (as filed)

Pin the site. Our suggestion is `resolver_chain[].hints`, which §4 already declares as
`<opaque object | null>` / backend-specific config and which already carries `neg_ttl` — it
needs no type change and it is naturally per-backend, which is the granularity an operator
wants (a ceiling on a third-party registry, none on their own).

### Landed here

`resolver_chain[].hints.max_ttl`, read per resolution by `_resolver_ceiling` and applied
through `_effective_lifetime` at both the expiry verdict and the surfaced `ttl`. We ship **no
default** — §6a.3's ceiling is a `MAY` and the corpus writes no number, for the reason §4.10
writes none. Enforcement point:
`test_registry_ttl_and_dispatch_grammar.py::TestResolverCeiling`, which now carries all four
`REG-TTL-RESOLVER-CEILING-1` rows plus the read-at-resolution row (one process, three configs
— a latched implementation answers the first one three times).

---

## SA-PY-14 — `EXTENSION-REGISTRY` §6a.9.1: which matcher evaluates `name_constraints`?

**Status:** ✅ **RULED 2026-08-19 — §4's matcher, and our interim IS the ruling** (arch
`c984f93`, **REGISTRY 1.15**; `ROUTING-2026-08-19-c` §1) · **Filed:** 2026-08-18 ·
**Found while:** implementing the v1.13 dispatch grammar (`c65bfe2`)
**Spec:** `extensions/EXTENSION-REGISTRY.md` §4, §6a.9.1 · **Read at:** arch `cf6871e`

### The ruling

*"This is the registry's name matcher, and it is the ONLY one `[MUST, v1.15]`."* Both glob
fields — §4's `name_format_dispatch[].pattern` and §6a.9.1's `name_constraints` — use it;
**there is one matcher per registry.** v1.13's *"scoped to this field"* was written to fence
the matcher off from `ENTITY-CORE-PROTOCOL` §5.4, which it still does, and it fenced off
`name_constraints` as collateral. Filed independently by two seats (go's spec-issue
`2026-08-18-e` and this entry), and it is a ruling rather than a cleanup **because the seats
had already diverged in code**.

**The class this entry named is adopted verbatim into the proposal record:** *a `<glob>` in a
schema block is an undefined referent unless a grammar is cited at that field.* Third instance
in two days (SA-PY-11, SA-PY-12, this) — **all three found by implementers, none by review**,
because a schema block reads as data, so a reviewer checks the field exists and an implementer
has to invent what it means.

### Landed here

Nothing to change — the interim was the ruling. What *was* owed is coverage: until 2026-08-19
the only `name_constraints` test in this repo used `*.lab`, which arch names as the reason the
divergence survived review (*"grammar-identical under every candidate reading"*). The four
discriminating rows now live at the call site in
`test_registry_ttl_and_dispatch_grammar.py::TestNameConstraintsGrammar`, with row 3 pinned at
the matcher because §6.3 makes a `/`-bearing name unregisterable.

**Measured cross-impl:** `entity-core-go`'s new `registry_issuer.name_constraints_grammar`
vector passes this peer **32/32** (their report `2026-08-19-…-three-way`). `entity-core-rust`
FAILs row 1 — `a?c` admits `abc` — and owes the landing.

### The gap

v1.13 closes the grammar for `name_format_dispatch[].pattern` and scopes it explicitly: *"it
is therefore a **registry-local matcher**, scoped to this field."* One subsection over,
§6a.9.1 declares `name_constraints: <glob | null>` and defines that glob **nowhere**. Same
extension, same handler, same domain — a user-facing name string — and the scoping sentence
reads that field out of the ruling that just landed beside it.

This is the D10 class the corpus already names (*a normative algorithm may not name a referent
it does not define*), and it is the third instance in two days after `EXTENSION-REVISION`
§2.4's `glob_match` (SA-PY-11) and §2.3's merge-config call site (SA-PY-12). The pattern is
consistent enough to be worth naming as a class: **a `<glob>` in a schema block is an
undefined referent unless a grammar is cited at that field.**

Not cosmetic: `name_constraints` decides whether a binding is issued at all
(`403 not_entitled` vs a signed, published binding). Two registries running the same operator
policy would admit different names.

### The ask

State which grammar §6a.9.1's `name_constraints` uses. If it is §4's, say so at the field; if
it is something else, define it. Either answer closes it — the current state cannot be
implemented twice the same way.

### What we do meanwhile

Evaluate it with §4's matcher (`name_glob_match`). It was `fnmatch`, which grants `?` and
`[…]` meaning nothing in the corpus grants anywhere, so the choice is between the one grammar
this extension defines over this domain and a stdlib no reading sanctions. **We report the
capability loss rather than requesting it back:** `?` and character classes are expressible
under neither candidate reading.

---

## SA-PY-13 — `EXTENSION-REGISTRY` §6a.3/§6a.9: `renew-request` can still mint the null-ttl binding D11 and D12 forbid

**Status:** ✅ **RULED 2026-08-18** (arch `c243577` → `040afe8` → `d1584a1`, REGISTRY
1.9→1.11) · **Filed:** 2026-08-18 · **Found while:** implementing D11/D12 (`224ef5e`) ·
**Adopted:** `c65bfe2`
**Spec:** `extensions/EXTENSION-REGISTRY.md` §6a.3, §6a.9, §6a.9.2 · **Read at:** arch
`9380d85` · core-go `18e24c3`

> **The ruling — inherit, do not refuse.** A three-step cascade: the request's own `ttl`, then
> the policy's `default_ttl` (current operator intent outranks history), then **the superseded
> binding's `ttl`**. Refusing would revoke a name by inaction, for a policy defect the
> registrant cannot see or fix, on the operation whose whole purpose is keeping the name
> alive. Step 3 is a **recovery** of the registry's own prior signed act — one value, already
> published, byte-identical at every conformant peer — and not the implementation-chosen
> default §6a.9.2 forbids one paragraph up. That distinction is the ruling.
>
> **The correction arch made to itself is the half worth carrying.** v1.9 asserted the cascade
> was *total* because §6a.3 guarantees step 3 — reading an invariant as a fact about stored
> bytes, which is the same mistake §6a.9.2 already documents about a stored bad policy. v1.10
> restored the terminal `403 policy_rejected`, and `entity-core-go` had by then **deleted its
> own guard on arch's instruction** and was minting the null the arc exists to prevent. *An
> unreachable branch that is asserted rather than enforced is how the shape it forbids gets
> minted.*
>
> v1.11 then bounded the other side (`max_ttl` + the resolver clamp), because the null was
> never the only way to reach an unrevokable binding — an uncapped requester-chosen `ttl`
> gets there with the field set.

### The gap the two new rules leave open — ✅ **CLOSED at v1.9; this subsection predates the ruling above**

*(Retained for the record, not open. Arch re-opened it expecting work and found it already
answered — `ROUTING-2026-08-19-c` §2. §6a.9 reads: `renew-request` resolves its `ttl` by a
three-step cascade and **never refuses for a missing one** `[MUST, v1.9]`. So "which status and
code" is **moot, and that is the answer**: there is no refusal, hence no code to pin. The
specific worry below — a curated registry with no policy entity, renew omitting `ttl` — is
`REG-RENEW-TTL-CASCADE-1` row (b) verbatim: the successor carries **the superseded binding's**
`ttl`, which §6a.3 makes non-null, so the cascade cannot resolve null. Arch also records that
declining to fix it unilaterally was right, because the divergence was shared with go and the
ruling covers both. Pinned here by `TestRenewCascade::test_row_b_a_curated_registry_inherits_the_predecessor`.)*

D11 refuses to *store* a live policy with no `default_ttl`; D12 refuses a **register-request**
whose resolved ttl would be null. Both are scoped to registration. `renew-request` mints a
binding by the same act (`_issue_binding` / `issueBinding`) and is covered by neither.

The reachable path does not even need a bad policy. Renew consults the issuer policy
*optionally* — a **curated** registry (§6a.8, no policy entity at all, which §6a.9.2 makes a
conformant configuration) has no `default_ttl` to fall back to, so a renew that omits `ttl`
resolves to null and issues a binding no conformant resolver will honor (§6a.4). §6a.3
requires a peer-issued binding to carry a finite `ttl`, and it does not carve out renewals.

**Both implementations have it, in the same shape.** py:
`_handle_renew_request` → `ttl = policy.get("default_ttl") if policy else None`, unchecked.
go: `register.go`, `else if p, armed := i.loadPolicy(hctx); armed && p.DefaultTTL != nil` —
`ttlPtr` stays nil and nothing tests it. So this is a cohort gap, not a py quirk, which is the
argument for ruling it rather than each seat patching to taste.

### Why we have not just fixed it

The refusal code is not derivable. D12's `403 policy_rejected` is a *policy* verdict, and a
renew that omits `ttl` against a curated registry has broken no policy — there is no policy.
`400 invalid_params` reads better for that case and worse for the seeded-bad-policy one. Two
plausible codes on a cross-impl-observable answer is precisely what §6a.9.2 pinned rather than
left to converge, so picking one here would be inventing wire behaviour in an implementation
repo.

### The ask

Rule whether §6a.3's finite-`ttl` requirement binds the renew path, and if so, pin the status
and code — including for the curated-registry case, where the missing input is the
*requester's* `ttl` rather than the operator's `default_ttl`, which may well point at a
different answer than D12's.

### What we do meanwhile

Nothing — the behaviour is unchanged and deliberately so, because the divergence is currently
**shared** with go and a unilateral fix would create the cross-impl split this entry exists to
prevent. Routed to arch and to core-go as an observation on their tree as well as ours.

---

## SA-PY-12 — `EXTENSION-REVISION` §2.3 vs §2.4: which matcher evaluates a **merge-config** pattern?

**Status:** ✅ **RULED 2026-08-18** in our favour (arch `86d6b20`, REVISION 3.12) · **Filed:**
2026-08-18 · **Found while:** implementing the SA-PY-11 ruling (`1bedce3`) · **Adopted:**
`b338f2f` (matcher) + `7e56047` (V7 + the order)
**Spec:** `extensions/EXTENSION-REVISION.md` §2.3, §2.4 · **Read at:** arch `9380d85` ·
core-go `18e24c3`

> **The ruling.** §2.4 now names **three** fields: merge-config `pattern` is the four forms.
> The decider is §5.1's own worked example — *"all `.lock` files use `source-wins`"* is a
> suffix match, **form 3, the single form §5.4 cannot express**, so the alternative reading
> made the section's own example unexpressible. V7 lands too (see below), and the ask about
> an infix form is answered by not adding one.
>
> **How the scoping error was made is the part arch recorded for reuse, and it generalizes to
> us.** The "and nowhere else" clause was scoped by a **census of `*`-bearing patterns**.
> `glob_match(config.data.pattern, …)` carries no `*` and appears in no pattern inventory, so
> *the field that most needed scoping was structurally invisible to the measurement that set
> the scope.* **When a rule is scoped by an inventory, the inventory's unit must be the thing
> the rule binds** — a lesson about gates, which is where this repo keeps finding the same
> shape.
>
> **And the filing produced a larger finding than the one filed.** Verifying our report,
> core-go found `pattern_specificity` called by §5.1 and defined nowhere — the D10 class, on a
> surface that decides which config wins, hence the strategy, hence the merged bytes, hence
> the version root. All three seats had invented one; ours was byte-identical to go's and
> rust's counted the `*`. That became R15 and is landed here at `7e56047`.

### The contradiction, in two sentences of one document

§2.3's merge-resolution pseudocode selects a per-path strategy with
`glob_match(config.data.pattern, path)` — **the function §2.4 defines**, invoked by name.

§2.4 scopes that function away from this call site in the same breath: *"That matcher is
scoped to `exclude` and `exclude_types` in this document and nowhere else … a `*` appearing
outside these two fields — **including elsewhere in this spec** — is §5.4's `*`."*

So §2.3 calls a function §2.4 says §2.3 may not call. One of the two sentences is wrong and
we cannot tell which from the text.

### Why it is not cosmetic

`system/revision/config/merge/path/{name}` patterns select a **merge strategy**, and strategy
decides the merged bytes, which are content-addressed. A pattern that matches on one peer and
not another produces different merged content for identical inputs — same class as SA-PY-11,
one surface over.

The readings differ on exactly one form. §2.4's forms 1/2/4 *are* §5.4, so the fork is
form 3, the trailing literal: under `glob_match`, `*.txt` matches `a/b/c.txt`; under §5.4 it
is a literal filename. That is a narrow but live difference, and it is the spelling an
operator would most naturally reach for on a merge-config.

### The part that is a divergence under **both** readings

This peer evaluated the call site with **`fnmatch`** until now. `fnmatch` is the only matcher
in play that supports `?`, character classes, and **infix** `*` — so `data/*.txt` matched
`data/notes.txt` here and matches nothing in `entity-core-go`, which evaluates this surface
with its four-form `globMatch` (`ext/revision/strategy.go`, `deletion_markers.go`, `18e24c3`).
An operator with an infix merge-config got `source-wins` on py and the default on go.

Neither ruled reading restores that pattern: the four forms have **no infix form**, ruled
deliberately, and §5.4's vocabulary has none either. **So `data/*.txt` is a capability py had
and no conformant peer has** — we are reporting the loss, not asking for it back.

Note also that §4.4.17 **V6** binds `exclude`/`exclude_types` only, so a merge-config pattern
outside the grammar is **storable** and then falls to form 4 (exact). That is the
accept-then-silently-mismatch shape V6 exists to prevent, one field away from where V6 was
put. Whether merge-config wants its own write-time validation is part of the same question.

### The ask

1. Rule which matcher §2.3 means, and make the two sentences agree.
2. If it is `glob_match`, say whether V6 (or an equivalent) binds `merge-config.pattern` —
   an unvalidated pattern on a hash-reaching surface is the SA-PY-11 hazard again.
3. If infix is wanted anywhere, this is the surface with a real use case for it (`*.txt`
   under a directory), which is worth knowing before the "no infix form" ruling hardens.

### What we do meanwhile

We implement **§2.3 as written** — the call site invokes `glob_match`, so we call
`_glob_match`, the same four-form function the exclude fields use. That converges py with go
today and removes a matcher no reading sanctions. Deliberately *not* justified by "go does
it": the justification is §2.3's own pseudocode naming the function, which go read the same
way. Pinned by
`tests/unit/test_revision_extension.py::TestMergeConfigStarScope::test_an_infix_pattern_matches_nothing_and_that_is_SA_PY_12`,
which asserts the loss rather than describing it, so the ruling has something that fails when
it lands.

---

## SA-PY-11 — `EXTENSION-REVISION` §2.4: `glob_match` is undefined, and `exclude_types` is matched two ways

**Status:** ✅ **RULED — FOUR CLOSED FORMS + WRITE-TIME REJECTION, 2026-08-18**
(arch `ROUTING-2026-08-18-i` §1; adopted here `1bedce3`)
**Filed:** 2026-08-18 · **Found while:** implementing the SA-PY-8 ruling (`cc73a60`)
**Spec:** `extensions/EXTENSION-REVISION.md` §2.4, §4.4.17 · **Read at:** arch `94ea5f2` →
`9380d85` · core-go `41ecf0b`

### The ruling

§2.4 now pins `glob_match` normatively as **four closed forms, tested in order** — `*`
match-all · `<literal>/*` subtree prefix (`ENTITY-CORE-PROTOCOL` §5.4 verbatim, crossing `/`
at any depth) · `*<literal>` trailing literal (byte suffix over the whole subject) ·
`<literal>` exact — and §4.4.17 **V6** rejects anything else at config write with
`400 config/invalid-exclude-pattern`. Nine `REV-GLOB-*` vectors ship with it.

**Both halves of (a) and (b) are answered.** `exclude_types` is glob, by the same four forms
over the type name (`REV-GLOB-TYPES-1`), so go's `matchesAnyExact` is the side that moves.

**The finding was upheld; our proposed fix was not.** We measured against Go's `path.Match`
as the reference and proposed doublestar. `path.Match` has no `**` at all, so it was never a
valid control — arch's correction, and the reason the intervening doublestar pin
(`ROUTING-2026-08-18-h` §1) was retracted before anyone built on it. Worth keeping: *the
report and the remedy are separate claims, and a correct finding does not make its proposed
fix correct.*

**Why rejection rather than definition** is the part to carry forward. A spec that omits `**`
and one that rejects it are indistinguishable until a config carries one; omission leaves each
peer to do something reasonable, and "reasonable" is how `path.Match` and `fnmatch` ended up
in two implementations. Only write-time rejection closes it, because an unrepresentable config
cannot be stored.

### What we did

Four forms in `_glob_match`, V6 in `validate_exclude_pattern` wired ahead of V2/V3 and ungated
by `auto_version`. `tests/unit/test_revision_exclude_glob.py` carries the nine vectors and
keeps `fnmatch` as an explicit control row. Landing it surfaced a **second** matcher in
`auto_version.py` reading `/*` as segment-scoped — the emission gate and the trie filter
disagreeing inside one peer — now unified.

---

## SA-PY-11 (original filing, kept for the record)

**Filed:** 2026-08-18
**Spec:** `extensions/EXTENSION-REVISION.md` §2.4 · **Read at:** arch `94ea5f2` ·
core-go `41ecf0b`

### Two gaps, and the first one is wire contract

**(a) `glob_match` is named and never defined.** §2.4's pseudocode filters versioned bindings
through `glob_match(pattern, relative)`. The filter decides which bindings enter a version
trie and **the trie root is the version's identity**, so the matcher's semantics are part of
the hash. Two peers that disagree about whether `ephemeral/*` swallows `ephemeral/a/b` commit
different version hashes for identical content, and neither is detectably wrong at the call
site — there is no error, just two DAGs that will not converge.

The specific fork that bites: in Go, `path.Match`'s `*` **does not cross `/`**; in Python,
`fnmatch`'s `*` **does**. Reaching for the obvious tool in each language produces two
different filters. `EXTENSION-QUERY` and the capability `matches_pattern` machinery each
define their own matching rules; §2.4 borrows a name from neither.

**(b) `exclude_types` is glob in the spec and exact in `entity-core-go`.** §2.4's pseudocode
says `glob_match(pattern, entity.type)`; `computeVersionedBindings` calls `matchesAnyExact`
(`ext/revision/snapshot.go`) — plain string equality. Any `exclude_types` entry carrying a
metacharacter is therefore a live cross-impl root divergence. Patterns without one behave
identically, which is every pattern either implementation currently ships, so this is latent
rather than firing.

**The ask:** define `glob_match` normatively in §2.4 (or point it at an existing definition
in the corpus), and rule whether `exclude_types` is glob or exact. Both are cheap now and
expensive after a peer has a DAG built on the other reading.

### What we did meanwhile — superseded by the ruling above

**(a)** We matched `entity-core-go`'s `globMatch` exactly — `*`/`?` not crossing `/`, `**`
binding at segment boundaries. **Both halves of that description are now non-conformant**, and
the reason is instructive: it was a faithful port of a matcher nobody had ruled, so it
inherited both `path.Match`'s segment scoping (wrong — form 2 crosses `/`) and a `**` the
corpus does not have.

**(b)** We followed **the spec** and globbed `exclude_types`, per the standing rule that the
spec is upstream. That call held: the ruling glob-matches `exclude_types` and go's
`matchesAnyExact` is the side that moves.

---

## SA-PY-10 — §5.5a/§PR-8: which peer frames a *stored* `dispatch_capability`'s resources?

**Status:** ✅ **RULED — GRANTER-FRAMED, 2026-08-18** (arch `ROUTING-2026-08-18-c` §2;
proposal of record `PROPOSAL-DISPATCH-AUTHORIZATION-FRAME`). **Our first reading, adopted
whole, and nothing we built changes.** §5.5a's landed text disposes of the losing side *by
name* — *"Helpers that use peer-relative form on foreign-granted caps are non-conformant"* —
so core-go's `installJoinFromData` is a minting helper the sentence already covers. The
"acceptance re-frames it" alternative is foreclosed for the reason we gave (reachable by an
attacker who arranges for something to be stored) plus one arch added: the rule exists
*because* the two frames are byte-identical for same-peer caps, so re-framing on acceptance
restores exactly the latency §5.5a was written to remove.

**Two things this closes.** (a) **Do not tune the checker.**
`continuations.join_target_received` reading WARN against core-go's fixture is ratified as
the correct result; declining to soften it was the right call and the fixture is theirs to
fix. (b) **The proximate cause is arch's, not the fixture author's** —
`EXTENSION-CONTINUATION` §3.5's worked example spells a cross-peer capability in
peer-relative form and *taught* the fixture that shape. We read it as "apparently without
meaning to be" on the second side; arch's ruling is that it is worse than that, and D2 fixes
it. `TestAForeignGrantedCapFramesAgainstItsGranter` is adopted upstream as the reference
shape for this class of proof.

**Original filing follows.** · **Filed:** 2026-08-18 · **Found while:** running the §5.2 resource
check on the in-process dispatch path for the first time (SA-PY-9)
**Spec:** `ENTITY-CORE-PROTOCOL` §5.5a / §PR-8 · `EXTENSION-CONTINUATION` §3.5, §3.6 step 5
**Read at:** `entity-core-protocol` `d382d2c` · `entity-system-architecture` `1e635f2`

### The question

§5.5a canonicalizes a capability's **own** resource patterns against the **granter's**
`peer_id`, and §PR-8 makes that the verifier's rule too: a bare peer-relative resource on a
foreign-granted cap authorizes only the granter's namespace, and presenting one cross-peer
MUST fail `403 capability_denied`.

A continuation's `dispatch_capability` does not obviously fit either side of that sentence.
It is minted by peer **A** (the installer), persisted at peer **B** (§3.2 step 5), and later
wielded **by B, against B's own namespace**, with `execute.capability` set to it (§3.6
step 5). Granter is A; the dispatch is local to B. So:

1. **Granter-framed** (what §5.5a says on its face) — A's peer-relative
   `system/inbox/target` names `/A/system/inbox/target`, authorizes nothing at B, and every
   continuation install helper MUST mint cross-peer form. This is what we do.
2. **Verifier-framed for a stored cap** — the cap was accepted at install *by B, about B*,
   so its patterns mean B's namespace and peer-relative form is the natural spelling.

Reading 2 has real pull: §3.5's own worked example spells the scope
`{resources: {include: ["peer_b/data/shared/*"]}}` — peer-relative, and evidently *intending*
peer B. Under reading 1 that example authorizes `/A/peer_b/data/shared/*`, which is nothing.

**Why it is not academic.** `entity-core-go`'s validator mints exactly the reading-2 shape
(`installJoinFromData` → `CreateDispatchCapability`: `Granter` = client identity, `resources`
= the join's own peer-relative targets), and under reading 1 the dispatch is refused. Their
peer does not notice because it never runs the resource check on that path at all (SA-PY-9),
so **no implementation currently holds an opinion here** — this surfaced the moment one of us
started checking.

**The question for arch:** does §5.5a's granter frame apply to a capability the verifier
itself accepted and stored, or does acceptance at install re-frame it? If the former, §3.5's
example is wrong and line 2708's "helpers MUST use explicit cross-peer form" needs to name
continuation install helpers explicitly.

### What we do meanwhile

**Reading 1**, because it is what §5.5a says and because the alternative re-opens V2(a)
under-enforcement by a different door: a rule that says "a foreign cap's peer-relative
patterns mean the verifier's namespace once the verifier has stored it" is one an attacker
reaches by getting something stored. Pinned by
`TestAForeignGrantedCapFramesAgainstItsGranter` (`tests/integration/`
`test_authz_resource_dimension_in_process.py`) — three rows driving the engine's own
predicate: foreign-granted + peer-relative denied, foreign-granted + cross-peer form
admitted, self-granted unaffected. The third is why our suite never moved: when granter ==
verifier the two frames are byte-identical.

**Visible cost:** core-go's `continuations.join_target_received` reads WARN against this peer
(deterministic, 3/3 — not its 200 ms sleep). Routed to them with the trace rather than
absorbed here.

---

## SA-PY-9 — §5.2: does the dispatch-level resource check bind an *internal* sub-dispatch?

**Status:** ✅ **RULED — YES, 2026-08-18** (arch `ROUTING-2026-08-18-c` §1). The check binds
every dispatch that carries a resource target, in-process included; `00b2c05` is conformant
and we owe nothing.

**But our framing was wrong, and the correction is the durable half.** We asked arch to
choose between "wire-entry" and "every dispatch". **§5.2 never had that axis** — its
condition is `resource_target is not null`, a test on the **field**, not on the door. There
was no ambiguity to resolve; there was a mis-reading to foreclose, and we supplied the
mis-reading.

Which also means **our characterisation of core-go was too generous.** We routed it as three
implementations splitting on a reading. Arch read the whole path at `94df9e6` and found
`makeLocalExecute` computes `childResource`, normalizes it, installs it as `childCtx.Resource`
— and *thirty lines earlier* hands the check a literal that omits it. **That is dropping a
field, not exercising a carve-out**: a materially stronger finding than the one we sent, and
the one arch routed. Corrected here rather than in the delivered packet, which stands as
sent.

**The lesson we take:** *when two peers differ, "they read the spec differently" is the
flattering hypothesis and it needs the same evidence as any other.* We reached for it without
checking whether the text had the axis we were attributing the disagreement to.

**Original filing follows.** · **Filed:** 2026-08-18 · **Found while:** chasing handoff (h) §4.2
**Spec:** `ENTITY-CORE-PROTOCOL` §5.2, §6.2 · `ENTITY-NATIVE-TYPE-SYSTEM` §9.4a ·
`EXTENSION-CONTINUATION` §3.5
**Read at:** `entity-core-protocol` `d382d2c`

### The question

§5.2 is written about EXECUTE: *"All four grant dimensions (handler, operation, peer,
resource) are verified at dispatch"*, and *"When `resource` is present, this is a secondary
defense-in-depth check — the dispatch-level `check_permission` handles the primary resource
check."* What it does not say is whether **dispatch** means the wire entry point only, or
every dispatch including a handler-to-handler sub-dispatch.

The corpus answers implicitly, twice, and both times in favour of "every dispatch":

- **§6.2** assigns `system/handler:register`'s install-path authorization to exactly this
  check — *"the standard dispatch capability check on `resource` validates that the caller
  may install/remove a handler at that path"* — and the handler performs none of its own.
  `register` is reachable in-process, so under the narrow reading its install path is
  authorized by nothing.
- **`EXTENSION-CONTINUATION` §3.5** requires the stored `dispatch_capability` be *"checked at
  dispatch time … against the final EXECUTE"*, and §3.6 step 5's dispatch is in-process.

But it is implicit both times, and the cohort has silently split on it:

| | in-process resource check |
|---|---|
| **entity-core-py** | absent until `00b2c05`; now runs it |
| **entity-core-go** | **absent** — `makeLocalExecute` calls `CheckPermission(types.ExecuteData{Operation: operation}, …)`, a literal with `Resource` nil, so Dimension 3 is skipped; `childResource` is computed twelve lines later and handed to the child context (`core/protocol/local.go`, `41ecf0b`) |
| **entity-core-rust** | **unverified** — no `check_permission` in the local branch of `make_execute_fn` in a read at `1a6955b`, but not an exhaustive search; routed as a question, not a finding |

**The question for arch:** confirm §5.2's dispatch check binds internal sub-dispatch, and say
so in the text — or, if a sub-dispatch is deliberately exempt, say what authorizes
`register`'s install path there.

### What we do meanwhile

**We check it** (`00b2c05`), matching the wire path exactly. Pinned by
`test_authz_resource_dimension_in_process.py`: a synthetic handler that performs no
`check_caller_permission`, so the assertion is about the dispatcher's verdict and not a
handler's, with in-scope controls on both seams and the wire rows in the same file so the
in-process rows read as a divergence between two paths.

**Why our suite never caught it:** every join/continuation test in this repo drives a **stub**
`_execute_dispatcher`, so no test in 3667 exercised the real in-process authorization at all.
The secondary handler-level check exists in **8 of the 70** non-`__init__` modules in
`entity-handlers`, so for the other 63 there was nothing between a sub-dispatch and any path
on the peer.

---

## SA-PY-8 — `EXTENSION-REVISION` §2.4 vs §6.1: are auto-version roots exclude-filtered?

**Status:** ✅ **RULED — EXCLUDE-FILTERED, 2026-08-18** (arch `ROUTING-2026-08-18-c` §3;
proposal of record `PROPOSAL-REVISION-AUTO-VERSION-EXCLUDE-PARITY`). **Adopted `cc73a60`** —
`compute_versioned_bindings` at `commit` (four call sites) *and* the filtered trie as the
auto-version root (D1), with the O(1) fast path kept for prefixes configuring no excludes.

**Confirmed and larger than we filed.** Establishing it turned up that **§6.1 contradicts
itself independently of any implementation**: its Amendment-2 paragraph requires a new
version's trie to carry explicit entries for every path bound in the parent's, which an
algorithm assigning `root = current_tracked_root(prefix)` can never do because it builds no
trie, and v3.3's D3 ordering rule names an augment step the pseudocode does not have. The
Algorithm block is the stale half, so the ruling is not a new constraint — it is what the
rest of §6.1 already required. Arch also confirmed the root cannot be filtered where it is
produced: `system/tree/root/{P}` comes from EXTENSION-TREE §3.4.1a driven by a
`tracking-config` with no knowledge of any revision `exclude`. §2.4 and §6.1 are **two
different roots**, not two readings of one.

**The trap, sharper than "inconsistent", and the half that mattered most here:** suppressing
the version *entry* for an excluded write does not suppress that path's *contribution to the
tracked root*, so the very next non-excluded write emits a version whose root commits to data
the config says is not versioned. **On the auto-version path the exclude did not work at all,
one write late.** Pinned by
`test_an_excluded_path_never_enters_a_version_root` (mutation-checked).

**`entity-core-go` is at no fault** — filtering at `commit` and not at auto-version is exactly
what the text said, and their row reaches them as a spec revision rather than a defect report.

**Original filing follows.** · **Filed:** 2026-08-17 · **Found while:** building
`entity_sdk.revision` (proving SA-PY-5's `exclude_patterns` row against the engine)
**Spec:** `extensions/EXTENSION-REVISION.md` §2.4, §4.4.1, §6.1
**Read at:** `entity-system-architecture` `5f3a50b`

### The question

§4.4.1's `commit` algorithm builds its trie from `compute_versioned_bindings`, which drops
every path matching the config's `exclude` / `exclude_types`. §6.1's auto-versioning
produces a version entry per write, and §2.4 **requires** `exclude` to cover
`system/revision/**` and friends whenever `auto_version: true` on a prefix that
encompasses them — the reentrancy rule.

What §6.1 does not say is where the auto-version entry's `root` comes from, and the two
readings are not equivalent:

1. **Re-snapshot per write** — the root is `compute_versioned_bindings` again, so excludes
   apply and auto-version roots equal what `commit` would produce.
2. **Derive from a maintained structural root** — the root is the tree extension's tracked
   root for the prefix (`system/tree/root/**`, EXTENSION-TREE §3.4.1), which is an
   incremental trie over *every* binding and has no exclude notion at all.

Reading 2 is what makes §6.1 cheap (one `trie_put` per write instead of a full rebuild),
and it is what this implementation does. Under it, **an explicit `commit` and an
auto-version of the same tree state produce different roots** the moment any exclude is
configured — and §2.4 forces excludes to be configured for exactly the prefixes where
auto-versioning is most likely to be on.

**The question for arch:** must a tracked structural root used as a version root be
exclude-filtered (making excludes a tree-extension concern, i.e. a field on
`system/tree/tracking-config`), or must §6.1 re-snapshot? A conformance suite cannot
currently tell a peer that picked differently from a peer that is wrong.

### What we do meanwhile, and the defect this exposed in us

**We apply excludes nowhere.** `_get_snapshot_bindings` (`entity_handlers/revision.py`)
takes every binding under the prefix and never reads the config; the tracked root does not
either. So `commit` and auto-version agree — by both being wrong in the same direction —
and a py peer's trie root for a configured prefix differs from a go peer's.

`entity-core-go` implements §4.4.1 as written (`computeVersionedBindings`,
`ext/revision/snapshot.go`) and leaves its own auto-version path on the other reading, so
the divergence is real in both directions: **py vs go at `commit`, and commit vs
auto-version inside go.** That symmetry is why this is filed as a spec question and not
only as our bug.

Not fixed in the same change that found it: filtering `commit` alone would replace one
uniform wrongness with an internal disagreement between two writers of the same head
pointer, which is the harder failure to debug. The gap is pinned by
`test_commit_does_not_yet_apply_config_excludes`
(`tests/integration/test_sdk_revision.py`), which fails the moment either half is fixed.

**Why the suite never caught it:** every exclude test in this repo drives config *write
validation* (§4.4.17 V1-V5), which reads the field. Nothing drove the snapshot, which does
not. The field was covered where it is checked and uncovered where it is used.

---

## SA-PY-7 — `EXTENSION-REVISION` §4.4.2 vs §4.4.6: `since` names two opposite things

**Status:** ✅ **RULED — THE COLLISION IS REMOVED, 2026-08-18** (arch `ROUTING-2026-08-18-i`
§3.3; adopted here `1bedce3`). **`fetch` keeps `since`** — exclusive watermark, walks toward
newer, unchanged. **`log` takes `start_at`** — inclusive anchor, walks toward older. All three
seats. There is no installed base to migrate, so the old spelling is simply gone:
implementations MUST NOT accept `since` on `log`.

**The sizing question was the whole ruling.** Arch asked whether the two paths genuinely
behaved differently; the measurement below said disjoint, and that promoted a prose fix to a
determinism pin. It also decided the *shape* of the fix — because both readings were
defensible for their own operation, the answer could not be "pick an inclusivity", so the
shared name went instead.

**And the third reading is settled with it.** §4.4.2's *"start after this version"* described a
behaviour no engine implemented; `start_at` is normatively **inclusive**, and the prose no
longer offers a third option. That half was ours to fix and is fixed.

We refuse `since` on `log` rather than ignoring it: an ignored field answers from HEAD, which
is a plausible page that is not the one asked for — the same silent-wrong-answer shape the
rename removes. The error names the operation each spelling belongs to, because a caller on a
pre-ruling copy of the doc made a documented mistake. Pinned at both the SDK boundary and the
handler beneath it (`tests/integration/test_revision_since_divergence.py`).

**Original confirmation and measurement follow.**

🟡 **CONFIRMED as a prose defect, 2026-08-18** (arch `ROUTING-2026-08-18-c` §4),
with one question back to us — **answered below, and the answer changed the sizing.**

**Arch's question:** did our two code paths actually *behave* differently, or did the two
readings only diverge on the page? Both spellings plausibly denote one thing — an exclusive
boundary at the old end, described from opposite directions — which would make this a
`hygiene`-class edit rather than a determinism pin.

**Answered against the engine, 2026-08-18:** they behave differently, **and by more than
inclusivity — the two return disjoint halves of the DAG.** With `v1 → v2 → v3`:

| call | this peer returns | reading |
|---|---|---|
| `fetch(since=v2)` | `[v3]` | exclusive stop marker at the old end |
| `log(since=v2)` | `[v2, v1]` | `since` is the *starting point* of a newest-first walk — **inclusive**, and every result is v2 or **older** |

One field name, two operations, and the sets do not intersect. A client that learned `since`
from `fetch` and reached for `log` gets back versions it already had, with no error — the
shape that fails silently. **So: determinism pin, not hygiene.**

**And a third reading nobody argued for, which is ours to fix either way:** §4.4.2's literal
text is *"Start after this version"*, and our `log` returns `since` itself — so it satisfies
neither metaphor. Separable from the direction question.

Evidence: `tests/integration/test_revision_since_divergence.py`, four rows, characterization
by intent — they assert today's behaviour so the ruling has something that fails when it
lands.

**Original filing follows.** · **Filed:** 2026-08-17 · **Found while:** building
`entity_sdk.revision`
**Spec:** `extensions/EXTENSION-REVISION.md` §4.4.2 (`log-params`), §4.4.6 (`fetch-params`)
**Read at:** `entity-system-architecture` `5f3a50b`

### The contradiction

Both operations take a `since: system/hash`. The two descriptions point in opposite
directions along the same DAG walk:

| section | field text | reading |
|---|---|---|
| §4.4.2 `log-params` | *"Start after this version"* | a **paging cursor** — resume walking toward the root |
| §4.4.6 `fetch-params` | *"Latest known version hash. DAG walk stops here."* | a **stop marker** — walk from HEAD, halt on arrival |

A walk from HEAD toward the root can only honour one of them per call: the cursor reading
returns everything *older* than `since`, the stop-marker reading returns everything
*newer*. On a linear DAG the two answers are disjoint.

### Why it is not academic — the implementations already split

* **This peer:** `log` implements the cursor reading and starts the walk **at** `since`
  (so `since` reappears as the page's first element — not "after" it either); `fetch`
  implements the stop-marker reading exactly.
* **`entity-core-go`:** `walkHistory(store, head, limit+1, params.Since)` walks from HEAD
  and skips `since` for **both** operations (`ext/revision/dag.go`), i.e. the §4.4.6
  reading applied to §4.4.2's operation.

So `log(prefix, since=X)` against a py peer and a go peer returns disjoint sets, and
neither is refutable from the text. A client paging a remote DAG gets the newest page
forever from one and the correct next page (with a duplicate) from the other.

### What we do meanwhile

Nothing is normalized. `entity_sdk.revision.RevisionClient.log` documents the split and
points at this entry, and `test_log_since_starts_the_walk_here_and_go_stops_it_here` pins
our behaviour so a change to it is deliberate. Silently normalizing at the SDK boundary
would hide a live cross-impl divergence, which is the opposite of this repo's job — and
unlike an absorbed `MAY`, there is no branch to pick: the two readings answer different
questions.

**Suggested resolution:** keep §4.4.6's stop-marker semantics for `fetch` (transfer wants
"what don't I have"), and give `log` an explicitly-named cursor field, or state that
`since` is exclusive-and-toward-the-root and say so in both sections. Either way the fix
is one sentence per section plus a conformance vector; the cost of leaving it is a
cross-peer paging bug that looks like data loss.

---

## SA-PY-6 — `SDK-EXTENSION-OPERATIONS` §4: six handler operations are filed as SDK workflows, and branches as tree data

**Status:** 🔴 **OPEN** · **Filed:** 2026-08-17 · **Found while:** building
`entity_sdk.revision`
**Spec:** `sdk/SDK-EXTENSION-OPERATIONS.md` §4 ("SDK Orchestration", "Tree Data") vs
`extensions/EXTENSION-REVISION.md` §4.1, §4.2, §4.3, §4.4.11-13
**Read at:** `entity-system-architecture` `5f3a50b`

### The contradiction

§4 splits the revision surface into *Handler Operations*, *SDK Orchestration (not handler
operations)*, and *Tree Data (not handler operations)*. The extension's §4.1 manifest and
§4.2 core/convenience table put every one of them in the handler.

**This one is not drift by neglect.** §17's v0.2 entry records it as a review decision:
*"Revision: … separated handler operations from SDK orchestration, branches/tags as tree
data."* So the entry is a request to **revisit a deliberate split** against the normative
manifest, not a report of a typo — which is why it is filed apart from SA-PY-5.

| §4 says | `EXTENSION-REVISION` says |
|---|---|
| `pull`, `push`, `diff`, `cherry-pick`, `revert`, `find-ancestor` are SDK workflows composing multiple dispatches | all six are handler operations in the **convenience** tier (§4.1 manifest, §4.2 table) |
| branches are `put("system/revision/branches/{name}", …)` | `branch` is an operation; storage is `system/revision/{H}/branches/{name}` (§3.1.1) |
| tags are `put("system/revision/tags/{name}", …)` | `tag` is an operation; storage is `system/revision/{H}/tags/{name}` |
| checkout is "read trie, batch-write bindings" in the SDK | `checkout` is an operation (§4.4.12) carrying the §4.4.4 transcription invariants |

### The three failure modes, worst first

1. **The branch/tag paths fail silently.** `{H}` is the prefix hash — branches are
   per-prefix and an unhashed path cannot say which prefix it means. A branch written §4's
   way lands, returns 200, and reads back with `get`; every revision operation reports it
   does not exist. Pinned by
   `test_a_branch_written_at_the_sdk_docs_path_is_invisible`.
   §4.3 separately says external callers SHOULD NOT hold `put` on the handler-owned
   namespace at all, so §4 is recommending a write the capability model is meant to refuse.

2. **A client-side `checkout` is a correctness bug, not a style choice.** §4.4.4's
   version-transcription invariants require the diff baseline to be the committed head's
   trie rather than the live tree, and require deletion-marker bindings to translate into
   live-tree *unbinds*. "Read trie, batch-write bindings" honours neither: it drops
   in-flight writes present in neither version, and it binds deletion markers into the live
   location index — the exact invariant §4.4.4 Amendment 3 exists to protect.

3. **A client-side `pull` is slower and worse.** §4.4.8 runs the fetch → incremental
   fetch-entities trie walk → merge loop **inside the peer**; composing it in the SDK puts
   every round of that walk on the wire.

### What we do meanwhile

`entity_sdk.revision` treats all six as the single dispatches they are, and exposes
branches/tags/checkout only through their operations. `fetch` / `fetch-entities` take a
`peer=` argument that redirects the **dispatch** rather than riding as a parameter, since
§4's `fetch(peer, prefix)` signature has no counterpart in §4.4.6's params type.
Enforcement: `TestTheWireWeSend`, `TestBranchesAreHandlerStateNotTreeData`.

### Suggested resolution

Move the six into §4's handler list marked *convenience (SHOULD)*; replace the "Tree Data"
block with the prefix-hashed paths as read-only inventory, cross-referencing §3.1.1; and
strike the client-side checkout recipe in favour of the operation, with a pointer to
§4.4.4's transcription invariants explaining why.

---

## SA-PY-5 — `SDK-EXTENSION-OPERATIONS` §4: the revision params and result shapes disagree with `EXTENSION-REVISION`

**Status:** 🔴 **OPEN** · **Filed:** 2026-08-17 · **Found while:** building
`entity_sdk.revision`
**Spec:** `sdk/SDK-EXTENSION-OPERATIONS.md` §4 vs `extensions/EXTENSION-REVISION.md`
§2.4, §2.5, §4.4.1-4.4.19, §4.5
**Read at:** `entity-system-architecture` `5f3a50b`

### The contradiction

The fourth instance of the ratified pattern (SA-2/-3/-4): the document an SDK author reads
has drifted from the normative extension it summarizes. On this surface it has drifted in
thirteen places — plus the four classification rows filed separately as SA-PY-6.

**Silent rows — the ones worth ruling first.** Each returns 200 and a wrong answer:

| concern | §4 (the SDK doc) | `EXTENSION-REVISION` | what happens |
|---|---|---|---|
| `log` page size | `count` | `limit` (§4.4.2) | unknown param ignored → the **entire DAG** comes back |
| `log` paging cursor | `cursor` | `since` (§4.4.2) | paging never advances |
| prefix-config excludes | `exclude_patterns` | `exclude` (§2.4) | nothing is excluded; with `auto_version` the reentrancy guard is silently unarmed |
| `merge` result status | `status: uint` — *200 clean, 409 conflicts* | `status: string`, nine values (§4.5) | `status == 409` is never true → a conflicted merge reads as clean |
| `status` result | `{head}` alone | `+ conflicts, pending, remotes, prefix` (§2.5) | a caller cannot see that the prefix is conflicted |

**Loud rows** — a `KeyError`, a `400`, one debugging session each:

| concern | §4 | `EXTENSION-REVISION` |
|---|---|---|
| `merge` source param | `theirs` | `remote_version` (§4.4.4) |
| `merge` conflicts | `[{path, base?, ours?, theirs?}]` | `[path]` — trie-relative strings (§4.5) |
| `log` / `fetch` results | bare objects with `cursor` | a `system/envelope`; entries in `included`, paged by `has_more` (§4.5) |
| `resolve` resolution | `resolution: Entity` | `resolved: hash?`, null = resolve-by-deletion (§4.4.5) |
| `fetch-entities` params | `(peer, hashes)` | `{prefix, snapshot, hashes}` — `snapshot` is what stops it being an open proxy onto the content store (§4.4.7) |
| `config` params | `config(prefix, settings)` | `{name, action, config, expected_hash?}` (§4.4.17) — no `name` → `400 config/missing-name` |
| `config` settings | `merge_strategy` | not a prefix-config field at all — strategy is per-path/per-type in the merge-config namespace (§2.3, §4.4.18) |
| `merge-config` params | `merge_config(path?, type?, config)` | `{scope, name, action, config}` (§4.4.18) |

### Triage, because they are not equally dangerous

The `merge` status row is the SA-PY-2 of this surface. A merge that left conflicts in the
tree answers `"merged_with_conflicts"`; code written against §4 asks `status == 409`, gets
`False`, and proceeds as if the merge were clean — no exception, no bad field, just a
branch that never runs. Proved against the engine by
`test_a_conflicting_merge_reports_a_string_status_never_409`.

The `exclude_patterns` row is second: it disarms a guard rather than dropping a value. §2.4
requires the exclude list to cover `system/revision/**` when `auto_version` is on, and
§4.4.17's V2 refuses a config without it — so spelled §4's way, the same request is
*refused* by the validator with the excludes sitting right there in the payload, and a
caller who works around the 400 by dropping `auto_version` gets neither. Proved by
`test_the_sdk_docs_exclude_patterns_is_a_field_nothing_reads`.

### What we do meanwhile

`entity_sdk.revision` speaks the extension's vocabulary and **absorbs** the three §4
spellings that are straight renames — `count` → `limit`, `theirs` → `remote_version`,
`exclude_patterns` → `exclude` — so a caller working from either document gets one
behaviour while this entry is open. Passing both spellings for one argument is a 400
naming this entry rather than a silent drop.

Two rows are **not** absorbed, because absorbing them would mean inventing a target:

* `merge_strategy` on a prefix config → 400 pointing at `set_merge_config`. Merge strategy
  lives in a different namespace written by a different operation; writing it into the
  prefix config would land a field nothing reads.
* `resolution: Entity` on `resolve` → 400 explaining that the entity must already be in the
  peer's content store and that the hash is what travels. Hashing it client-side would hand
  the peer a hash it cannot resolve — a 404 one layer away from the mistake.

**Retire the absorptions when this is ruled** (`AGENTS.md`: an absorption is a debt to the
ruling). The greppable markers are `_ABSORBED_LOG_PARAMS`, `_ABSORBED_MERGE_PARAMS`,
`_ABSORBED_CONFIG_FIELDS` in `entity_sdk/revision.py`.

---

## SA-PY-4 — `SDK-EXTENSION-OPERATIONS` §6: the query result shape and one operator name disagree with `EXTENSION-QUERY`

**Status:** ✅ **RULED — closed 2026-08-17** (`SDK-EXTENSION-OPERATIONS` 0.8.1, **SA-4**;
verified live at arch `5f3a50b`) · **Filed:** 2026-08-17 · **Found while:** building
`entity_sdk.query`

### The ruling

§6 now reads `matches: [{path?: string, hash: hash, type: string}]` with `has_more`, and the
operator list spells `not_eq` — each with the pre-ruling text recorded inline as what the
line wrongly said. All four rows resolved the way the entry predicted: align §6 to
`EXTENSION-QUERY`.

**What changed on our side, at `70493c9`+:** the compatibility aliases are **removed** —
`QueryResult.entries`, `Match.content_hash`, and the `neq` operator spelling. They existed
to bridge a defect in a document that has since been corrected, and a name no spec defines
is a local divergence, which is the thing this implementation exists to *find* rather than
ship (`AGENTS.md`: no legacy / back-compat code). `neq` now raises `400 invalid_operator`
naming the ruling that moved it, since a caller on a pre-0.8.1 copy made a documented
mistake rather than a typo.

---

**Original entry, as filed:**
**Spec:** `sdk/SDK-EXTENSION-OPERATIONS.md` §6 vs `extensions/EXTENSION-QUERY.md` §4.3, §4.4
**Read at:** `entity-system-architecture` `0c6cadd`

### The contradiction

§6 gives `QueryResult` as:

> `entries: [{path: string, content_hash: hash, entity?: Entity}]`, `cursor: string?`, `total: uint?`

`EXTENSION-QUERY` §4.3 pins `system/query/result` as `matches` (of
`system/query/match`), `total`, `has_more`, `cursor?`; §4.3's `system/query/match` is
`{path?, hash, type}`. §4.4's not-equal operator is `not_eq`; §6's list says `neq`.

| concern | §6 (the SDK doc) | `EXTENSION-QUERY` (normative) |
|---|---|---|
| result list field | `entries` | `matches` |
| hash field | `content_hash` | `hash` |
| paging flag | *(absent)* | `has_more` |
| `path` | shown as always present | **optional** — absent for content-store-only entities (§5.4) |
| not-equal | `neq` | `not_eq` |
| entity delivery | `entity?` inline per entry | `include_entities` → a `system/envelope` with `data.included` |

### Why it is lower severity than SA-PY-2, and worth saying so

**Every one of these fails loudly.** `result["entries"]` is a `KeyError`; `neq` is a
`400 invalid_operator` from the handler; a missing `has_more` is a missing key. Nobody ships
a silently-broken query the way SA-PY-2 ships a silently-dead subscription. So this is a
**nuisance-tier** entry: it costs each SDK author one debugging session and no correctness.

It is still worth fixing, for the same reason as the others — §6 is the document an SDK
author reads, and "the SDK spec's field names are wrong, use the extension's" is knowledge
currently transmitted by rediscovery.

### What we did

`entity_sdk.query` speaks the **normative** names and aliases §6's:
`QueryResult.entries` → `matches`, `Match.content_hash` → `hash`, and
`normalize_operator` maps `neq` → `not_eq` (raising the handler's own
`400 invalid_operator` for anything unknown). The `system/envelope` wrapper the handler
returns under `include_entities` is unwrapped, so `Match.entity` reads the same either way
and callers never branch on the envelope. Enforcement:
`tests/integration/test_sdk_query.py::TestOperatorSpelling` and `::TestResultFieldNames`.

### What upstream could rule

**Align §6 to `EXTENSION-QUERY` §4.3/§4.4** — the extension is normative, the handlers
implement it, and §6 is the outlier in all six rows. The `entity?`-inline vs
`included`-envelope row is the only one where §6's shape is arguably nicer; if that is
wanted, it is a change to the *extension* and the engines, not a doc edit.

### The pattern across SA-PY-2, -3 and -4

Three entries, one shape: **`SDK-EXTENSION-OPERATIONS` has drifted from the extension specs
it summarizes**, on the event vocabulary (§3), a unit (§3), and a result shape plus an
operator name (§6). Each was found by building the wrapper the doc exists to describe. That
suggests the useful upstream action is not three patches but **a pass reconciling
`SDK-EXTENSION-OPERATIONS` against each extension's normative schema**, plus whatever gate
keeps them from drifting again — the same "declared enumeration vs. emitted value" corpus
check `EXTENSION-REGISTRY` §6a.9 already routed for a closely related failure.

---

## SA-PY-3 — `SDK-EXTENSION-OPERATIONS` §3: `rate_limit` is per-second in the SDK spec and per-minute everywhere else

**Status:** ✅ **RULED — closed 2026-08-17** (`SDK-EXTENSION-OPERATIONS` 0.8.1, **SA-3**;
verified live at arch `5f3a50b`) · **Filed:** 2026-08-17 · **Found while:** building
`entity_sdk.subscription`

### The ruling

§3 now reads *"Max notifications per **MINUTE** (0.8.1, SA-3 — this line read 'per second';
`EXTENSION-SUBSCRIPTION` §2.4 is the normative schema and says per minute)"*. Resolved as
predicted.

**No change on our side.** The parameter stays `rate_limit_per_minute`: the ruling fixed the
document, and carrying the unit in the name keeps the mistake unspellable regardless of
which revision a caller read.

---

**Original entry, as filed:**

**Spec:** `sdk/SDK-EXTENSION-OPERATIONS.md` §3 vs `extensions/EXTENSION-SUBSCRIPTION.md` §2.4
**Read at:** `entity-system-architecture` `0c6cadd`

### The contradiction

`SDK-EXTENSION-OPERATIONS` §3, in the `SubscribeParams.limits` block:

> `rate_limit: uint?` — Max events **per second**

`EXTENSION-SUBSCRIPTION` §2.4, the normative schema for the same field:

> `rate_limit: {type_ref: "primitive/uint", optional: true}` ; Max notifications **per minute**

The two differ by **60×**. Our engine implements the extension's reading — a
60-second sliding window in `_SubscriptionEntry.check_rate_limit` — so we believe the
extension is right and the SDK doc is stale, but that is an inference, not a ruling.

### Why it matters more than a typo

Nothing in the response distinguishes the two. `SubscriptionInfo.limits` echoes the number
the server stored, not the window it will apply, so a caller asking for `rate_limit: 10`
cannot tell from the result whether they got 10/sec or 10/min. Two conformant peers reading
different documents would both look correct and drop notifications at rates 60× apart. The
symptom lands on the *subscriber* as unexplained missing events, far from the cause.

### What we did

Named the SDK parameter **`rate_limit_per_minute`**, so the unit is in the name and the §3
reading cannot be expressed by accident. It maps to the pinned wire field `rate_limit`
unchanged — the divergence is absorbed at the SDK boundary, not forwarded to the caller
(`AGENTS.md`, the `MAY`-absorption rule). Enforcement:
`tests/integration/test_sdk_subscription.py::TestRateLimitUnit`.

### What upstream could rule

Almost certainly: **fix §3 to say "per minute."** The extension is normative, three
implementations follow it, and the SDK doc is the outlier. Worth confirming rather than
assuming, because the opposite ruling would change engine behaviour in every impl.

---

## SA-PY-2 — `SDK-EXTENSION-OPERATIONS` §3: the `events` filter vocabulary matches nothing on the wire

**Status:** ✅ **RULED — closed 2026-08-17** (`SDK-EXTENSION-OPERATIONS` 0.8.1, **SA-2**;
verified live at arch `5f3a50b`) · **Filed:** 2026-08-17 · **Found while:** building
`entity_sdk.subscription`

### The ruling

§3 now reads *"Event types to filter (`"created"`, `"updated"`, `"deleted"`); null = all
three. (0.8.1, SA-2 — this line read `("put", "remove")`, which matches nothing on the
wire.)"* Resolved as predicted, and the ruling adopted the entry's own framing of the
failure mode.

### The decision this forced on us — the `put`/`remove` alias

While the entry was open, `normalize_events` accepted **both** vocabularies, because §3
documented `put`/`remove` as *the* filter spelling and a caller following it deserved a
working subscription. After the ruling that spelling names **nothing for this parameter**,
so the alias became a local extension — and an SDK accepting a spelling no document defines
manufactures exactly the divergence this repo exists to find in other people's stacks.

**Removed.** `normalize_events` now accepts only §3's three values.

**The subtlety worth keeping:** `put`/`remove` remain fully normative as
`ChangeEvent.event_type` in `SDK-OPERATIONS` §6.1 — the L1 `watch()` surface, which is
untouched. So a caller who reads an event off `watch()` and passes that word to `subscribe`
is confusing **two real vocabularies at two levels**, not making a typo. The 400 names the
distinction and gives the mapping (`put` → `created + updated`) rather than merely refusing.
Enforcement: `test_put_and_remove_are_rejected_and_the_error_names_the_confusion`.

---

**Original entry, as filed:**

**Spec:** `sdk/SDK-EXTENSION-OPERATIONS.md` §3 vs `extensions/EXTENSION-SUBSCRIPTION.md` §2.1, §3.1
**Read at:** `entity-system-architecture` `0c6cadd`

### The contradiction

`SDK-EXTENSION-OPERATIONS` §3, in `SubscribeParams`:

> `events: [string]?` ; Event types to filter (**`"put"`, `"remove"`**); null = all

`EXTENSION-SUBSCRIPTION` pins a **three-value** vocabulary, in three separate places:

| where | text |
|---|---|
| §2.1 notification schema | `event: {type_ref: "primitive/string"}` ; **`"created"`, `"updated"`, `"deleted"`** |
| §3.1 subscribe pseudocode | `events = params.events or ["created", "updated", "deleted"]` |
| §4 matching | `if event_type in subscription.data.events` |

The filter is an **equality test against the stored list**. So a subscription created with
the SDK spec's spelling stores `["put", "remove"]`, and every event the engine produces
(`created` / `updated` / `deleted`) fails that membership test.

### Why it is not a wording nit

**The result is a subscription that matches nothing, silently, for its entire lifetime.**
It is created successfully, returns a `subscription_id`, appears in the tree, and never
fires. There is no error and no moment at which it looks wrong — the same failure shape this
repo already catalogued for reserved `EmitPathway.subscribe` patterns.

And the audience is precisely wrong: §3 is *the document an SDK author reads*. An implementer
building a subscription wrapper from the SDK spec — which is its stated purpose — produces a
broken wrapper, while one who happens to read the extension spec instead does not.

Verified against our engine rather than argued from the text:
`test_the_raw_sdk_spelling_would_match_nothing_on_the_wire` drives the engine's own filter
expression with `["put", "remove"]` and asserts every `ChangeKind` is dropped.

### What we did

`entity_sdk.subscription.normalize_events` accepts **either** vocabulary and emits the wire's:
`put` → `created` + `updated` (which is `SDK-OPERATIONS` §6.1's own projection — "put covers
both create and update"), `remove` → `deleted`. **An unrecognized name raises `400
invalid_events`** rather than passing through, because silence is the failure being
prevented — a typo'd event must not become a subscription to nothing.

### What upstream could rule

1. **Amend §3 to the three-value vocabulary** — smallest change; the extension is normative
   and the engines already implement it.
2. **Keep §3's two values and make the handler translate** — moves the projection server-side
   and makes both spellings valid on the wire. Larger, and it changes stored subscription
   entities across impls.
3. **Say explicitly that both are accepted**, and pin which one is stored.

(1) is what we would expect and would adopt same-day. The choice matters less than that
one of them becomes the answer, because today the two documents are both citable.

### Cross-impl question worth asking with it

Same shape as SA-PY-1's: **if go's or rust's SDK built its subscribe wrapper from §3, their
`events` filter is storing `["put", "remove"]` right now and those subscriptions never
fire** — and a subscription that never fires reads as "nothing changed upstream," not as a
bug. Worth a measured read of both before the ruling rather than an assumption either way.

---

## SA-PY-1 — `SDK-OPERATIONS` §9.1 / §9.2: "implemented as `list(...)`" cannot be satisfied literally

**Status:** ✅ **RULED — closed 2026-08-17** · **Filed:** 2026-08-17
**Found while:** building `entity_sdk.discovery`
**Spec:** `sdk/SDK-OPERATIONS.md` §9.1, §9.2, §3.3, §9.3

### The ruling

**Upstream ruled option 1 — amend the note — at `SDK-OPERATIONS` 0.8.1, tagged `SA-1`.**
Verified live in `entity-system-architecture` `7cfb71d` (the entry below was written against
`0c6cadd`; the ruling had landed by the time we went to route it, which is why it was never
sent).

§9.1's note now reads *"a **prefix scan** under `system/handler/`"* with a normative box:

> **The scan MUST be recursive; a single-level `list` returns nothing useful here
> (0.8.1, SA-1).** … Implement this as a recursive walk over §3.3 `list`, or as an L0
> location-index prefix scan where one is available; **both satisfy §9.3 and neither is the
> single-level operation this note previously named.** The failure mode of the literal
> reading is an empty result rather than an error — it looks like a peer with no handlers,
> not like a bug, which is why it survived review.

§9.2 carries the same note for `system/type/`.

**No change needed here.** `entity_sdk.discovery._walk` is the recursive-walk branch the
ruling sanctions, and it was written before the ruling for the reasons the ruling gives.
Our depth cap (`MAX_WALK_DEPTH = 12`) is a local DoS bound, not a conformance narrowing —
handler and type paths are a handful of segments deep.

*(Kept rather than deleted: the file's format is that an entry records the ruling. The
analysis below is what we filed and is left intact so the ruling has its question attached.)*

---

**Original entry, as filed:**

**Spec:** `sdk-domain/specs/SDK-OPERATIONS.md` §9.1, §9.2, §3.3, §9.3

### The contradiction

§9.1 and §9.2 each close with an implementation note:

> Implemented as: `list("system/handler/")` + reading each manifest/interface entity.
> Implemented as: `list("system/type/")` + reading each type definition entity.

§3.3 pins `list` as a conformance MUST:

> Single-level. Direct children only, not recursive. … **Conformance:** L1 `list` MUST return
> entries conformant to the Entry shape (single-level, immediate children, all four fields
> populated).

These two cannot both hold, because the entities in question are not flat children of those
prefixes. Both storage conventions embed a **slash-bearing name** in the path:

| entity | written to | source |
|---|---|---|
| handler interface | `system/handler/{pattern}` | `register_handler_manifests`, `entity_core/types/registry.py` |
| type definition | `system/type/{name}` | `ENTITY-NATIVE-TYPE-SYSTEM` §4.1 convention |

A pattern is `system/tree`, so its interface is at `system/handler/system/tree`. A type name
is `system/tree/listing`, so its definition is at `system/type/system/tree/listing`. A
single-level `list("system/handler/")` therefore returns the branch `system` and **zero
interfaces**.

### Why it is not merely a wording nit

§9.3 makes membership normative:

> The returned set **MUST include every** `system/handler/interface` (resp. `system/type`)
> entity reachable under the caller's capability scope.

So the literal reading of the §9.1 note satisfies one sentence by returning an empty list and
violates a MUST two sections later. A clean-room implementer following the note gets a helper
that silently returns nothing — the failure mode is an empty result, not an error, which is
the hardest kind to notice.

### What we did

`entity_sdk.discovery` **walks** (`_walk`, depth-capped at 12, capability failures below the
root swallowed per §9.3's "absence is not signaled"). Membership is satisfied; the note is
not followed literally. Documented at the call site so the divergence is deliberate and
findable.

### What upstream could rule

1. **Amend the note to "walk"** — smallest change, matches every implementation that
   currently works, and leaves the storage convention alone.
2. **Flatten the storage convention** — escape the slashes so the prefixes really do have flat
   children. Larger blast radius; changes paths that are already load-bearing across impls.
3. **Add a discovery operation** — have the handler answer `list-interfaces` directly rather
   than making every SDK re-derive it from tree shape.

We have no stake in which. (1) is the cheapest and we would adopt it same-day.

### Cross-impl question worth asking with it

Go's and Rust's SDKs both expose `discover_handlers`. **If they single-level list, their
helpers are returning empty or partial sets right now** and nobody would have noticed, because
an empty discovery result looks like a peer with no handlers rather than like a bug. Worth a
measured read of both before the ruling, not an assumption either way — and worth noting the
absence-of-evidence hazard cuts both directions here.
