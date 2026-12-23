# entity-core-py — status

_Updated: 2026-12-23 · release: **0.12.0**, implementing Entity Core Protocol **0.8.5** (conformance suite 1.4), with `EXTENSION-REVISION` 4.2 and `EXTENSION-CONTENT` v3.9, and the COMPUTE and CONTINUATION drafts built ahead of their fold_

## Where it is

Python reference implementation of the Entity Core Protocol, at **0.8.5** (wire identifier `entity-core/1.0`).
It is built clean-room — directly from the specification, with no shared code with the
other implementations — so its real job is to prove the spec is clear and complete
enough to build a compatible peer from scratch, and to act as an interoperability peer
for the Rust and Go implementations.

The codebase is a `uv` workspace of four packages in a strict tier order —
`entity-core` (0) → `entity-handlers` (1) → `entity-sdk` (2) → `entity-cli`
(presentation) — with imports only ever pointing downward, enforced by
`tests/unit/test_package_layering.py`. The declared edges are narrower than the
tiers: `entity-sdk` depends on `entity-core` alone, reaching handlers by
dispatching to pattern strings rather than importing them.

- **entity-core** — the minimal, stable protocol library: `crypto/` (Ed25519/Ed448
  identity, signing, hashing), `protocol/` (Entity, Envelope, messages, framing),
  `capability/` (tokens, checking, delegation), `storage/` (ContentStore, EntityTree,
  EmitPathway), `types/` (definitions + registry), `utils/` (ECF encoding), `peer/`
  (Peer, PeerBuilder, Connection), and `handlers/` (**registry + context + bootstrap
  only**), plus `conformance/`, `diagnostic/`, and `sdk/`.
- **entity-handlers** — the standard, optional handlers: tree, system, storage, query,
  manifest, capability, role/role-policy, identity, attestation, quorum, subscription,
  inbox, continuation, history, revision, auto-version, compute, route, relay, discovery
  (incl. mDNS), registry (incl. peer-issued), type (handler/constraint/narrowing/
  analysis), and the `content/`, `encryption/`, `host_filesystem/`, and `substitute/`
  sub-packages.
- **entity-sdk** — the L1 operation surface (`EntityClient`: get/put/put_cas/list/remove/
  has/watch/unwatch + `execute`), the §12 error hierarchy, path resolution, change events,
  the Level-0 `store` surface, and the L3 extension wrappers (`subscription`, `query`,
  `registry`, `revision`, `handlers`).
- **entity-cli** — the user-facing CLI (`entity-core start` / `connect` /
  `list-identities`), holding no protocol knowledge of its own.

Maturity: reasonably mature for a research preview. A broad suite backs it — **`make test`
measured 2026-12-23 from a fresh clone of 0.12.0 at `8451 passed, 83 skipped, 2 xfailed in 235.50s`, exit 0.** The
skips are expected: `tests/interop/` needs a live peer from another implementation, rows that
asserted the withdrawn live `http` surface skip rather than pass falsely, and five
`tests/conformance/` rows read vectors or specification text from a sibling checkout the container cannot see.
This release is **0.12.0**, which implements Entity Core Protocol **0.8.5**. Some of its changes can
break an existing caller; `CHANGELOG.md` lists each under *Changed in ways that can break an existing
caller*. (The previous release, 0.11.0 of 2026-12-03, implemented protocol 0.8.4.) The release number is this package set's own and is
deliberately **not** the protocol version; see the top of `CHANGELOG.md` for why. This is
**not a 1.0 API commitment.** The canonical build/test path needs only `make` + `podman`
on the host (a pinned `Dockerfile` carries the exact Python + `uv`); local dev needs
**Python 3.12** (`.python-version` pins it) and `uv`.

## 0.12.0 implements Entity Core Protocol 0.8.5, measured at the release's own code (2026-12-23, latest)

- **Entity Core Protocol 0.8.5 is the 0.8.4.20 text released under its own number**: nothing normative moved
  between them, so what the sections below built and measured against 0.8.4.20 holds at 0.8.5. Everything in them
  since 2026-12-03 ships in 0.12.0; `CHANGELOG.md` lists it, the changes that can break an existing caller first.
- **`make test` from a fresh clone: `8451 passed, 83 skipped, 2 xfailed`, exit 0.**
- **Measured with the Go implementation's cross-implementation validator at both content-hash formats: exit 0 on
  every pass that ran.** The all-surfaces pass reads **`2106 · 2089 P · 16 W · 0 F · 1 S @
  sha256:24aa1379…cdfe769`** (the check-set digest) at SHA-256 and `2090 P · 15 W · 0 F · 1 S` at SHA-384, on the
  same check set the Go implementation gates itself on; one row moves between pass and warning from run to run. The one skip is the declared §3.3 row: this peer registers a catch-all handler,
  so the `404` on an unregistered path cannot be constructed against it (`SA-PY-36`). Every `entity_native` row
  passes, the new row for a handler's `max_scope` among them. Not run against this peer: the `tls13` pass (not
  built here, `SA-PY-97`), the `host/process` pass (not built here), and a pass that needs a flag only the Go
  implementation has.
- An earlier reading of the per-file revision pass, on 2026-12-21, scored a stale build of this peer instead of
  its tree. That was the validator's harness, since fixed there; at this release the pass reads 36 of 36.

## Every peer runs the revision 4.0 merge, and a token minted under a chain that forbids delegation cannot be delegated (2026-12-21)

- **The per-file merge is the only merge.** `EXTENSION-REVISION` 4.0 folded it: each file is decided by its own
  writes, two peers holding the same writes hold one version whatever order they met them in, and an open conflict
  travels inside the version as a record under `.conflicts/`. This peer had built it ahead of the fold behind a
  switch; the switch and the 3.21 merge are now gone, along with `merge_order`, `converged_identical` and the
  peer-local conflict store. The published conflict and version-entry types now say what the merge writes; both had
  still described the retired shape. Measured against the Go implementation's validator, this peer's default build
  passes every revision row except three about merging across a shallow history boundary, where it answers `409
  shallow_history` and asks for more history rather than ever answering differently from a peer that holds it all.
- **A commit that finds nothing new still brings the live tree's conflict records into step**, and **an open
  `.merge-rule` is shown like any open conflict** and gives no rule to any reader until it is resolved.
- **Entity Core Protocol 0.8.4.18**: a mint at a caller's request that a chain forbids but does not refuse (one
  that passes on no grants) now carries `max_delegation_depth: 0` and lives within the chain's least
  `max_delegation_ttl`. It carried no delegation limit at all, so the token it minted could be delegated.
- **`system/role:define` judges a grant readable before it measures authority**, answering `400 invalid_request`
  for a malformed grant (a `peers` template among them) where it answered `403 scope_exceeds_authority`.
- **Revoking a capability now ends every handler grant built under it, however many hops down.** A handler
  registered at a caller's request can register another on its own behalf. With the caller's token revoked or
  expired, handlers two or more such hops below it kept running, because the liveness check stopped after the
  first hop. It now follows every hop (core §6.2 rule 3), and so do the policy-entry and handshake readers that
  share it.
- **A `merge` from strictly behind answers `fast_forward` whatever it carries**, and a call whose per-call values
  decide nothing is never resolved by the peer's own merge configuration (REVISION 4.2 §4.4.4). Both were found by
  the Go implementation in its own code, and both were here too.
- **A merge over a shallow history now finds the state wherever revision 4.2 says it can**, and still answers `409
  shallow_history` everywhere else. Measured against the Go implementation's validator, every revision row passes.
- **An entity-native handler registered over the wire is ceilinged by the `max_scope` it declared**, on an act
  for its caller, and reads its own program under its grant alone. The `max_scope` was dropped when dispatch
  resolved a handler registered by `system/handler:register`, so the handler's grant was the ceiling. The Go
  implementation's validator found it with a new row; every `entity_native` row now passes.
- **Still open:** `EXTENSION-HOST-FILESYSTEM`'s next amendments (the reserved `.entity/host-filesystem/` name and
  its rows). It is an extension; nothing in the core is open.

## A peer's own merge configuration resolves as the specification says, and a commit moves no record its caller may not write (2026-12-19)

- **A peer's own merge configuration now resolves what going in leaves open the way the per-file draft says.** A
  configured built-in strategy decides as the version's rule would with it in. A conflict holding a delete goes to the
  configured `deletion_resolution`, never to a merge handler. A handler is asked only where the conflict holds exactly
  two different entities, so two writes of one entity count once. A conflict it closes leaves no kept copies behind.
  Before this, only a configured handler resolved anything, writes were counted rather than entities, and closed
  copies were left marked deleted instead of removed. The other two implementations' validator found it: one row
  failed here and passes now.
- **A commit that would change a conflict record its caller may not `put` is refused whole**: `403
  capability_denied`, no version, the head where it was. It used to make the version and skip that record. The
  specification's rule for caller-authorized writes is that a denied path fails the whole operation.
- **Auto-versioning leaves the live conflict records alone**, as the draft's twelfth revision now says; this peer
  already did, and a test now holds it.
- **The rows behind these did not exist here.** This peer's own resolution had no test of its own. Five now drive
  it, and a sixth closes a gap the same work found: nothing checked that a merge asked for with a strategy removes
  the kept copies of a conflict it closes.

## A pick under the per-file merge judges by value, never drops a file, and makes nothing when it changes nothing (2026-12-18)

- **The specification's authors ruled all three questions about the pick rule (per-file DRAFT 11), the way this peer
  proposed, and it is built.** A pick that would change nothing makes no version and leaves the head where it is. A
  path is judged by what the head holds there, not by its history. A file named like a kept copy is picked like any
  other unless it still is one.
- **A pick that takes its own side over an open conflict now ends that conflict's kept copies**, as `resolve` does; a
  copy someone edited stays.
- **An `undecided` pick names only the paths the caller may read**, and none where it may read none.

## A pick under the per-file merge is decided by its caller or not made, and an edited kept copy stays (2026-12-18)

- **Under the per-file merge, `cherry-pick` and `revert` record no conflict.** Where the head has changed a path the
  pick would change, or holds it open, the call's `strategy` decides (`source-wins` or `target-wins`); without one the
  pick changes nothing and answers `undecided`, naming the paths.
- **`resolve` leaves a kept copy someone edited.** A copy is part of the conflict only while it holds the entity it was
  named for; once edited it is that person's file.
- **A merge with nothing coming in names no version** (`already_in_sync`, `already_ahead`), with or without the switch.
- Three questions about the pick rule are with the specification's authors: whether a pick that changes nothing
  should make a version, whether "changed since" means a different value or any write, and whether a file named like
  a kept copy can be picked (today it cannot).

## Each file decided by its own writes, built behind a switch; a deepening pull fetches every tree it admits (2026-12-18)

- **The per-file merge is built, off by default** (`entity-core start --revision-perfile`, or an image built with
  `make build PERFILE=1`). It is the `EXTENSION-REVISION` draft that folds as 4.0: a file's state comes from the
  writes to it that nothing later supersedes, so going in decides nothing and peers holding the same writes hold the
  same version in any order. An open conflict is recorded inside the version, at `.conflicts/{path}`, so every peer
  that holds the version shows it, and a person closes it by writing. A version that only merges is marked
  `derived: true`, and a receiver checks it before going in, refusing one that does not recompute. With the switch
  off, nothing changes: this peer runs `EXTENSION-REVISION` 3.22.
- **A `pull` that deepens past a shallow history now fetches the trees of the versions it admits.** It fetched their
  version entries only, so the remote pointer could reach versions whose files this peer did not have. A remote that
  sends whole small trees with each `fetch` page hid it.
- `revision.checkout()` in the SDK now says what 3.22 says: an uncommitted change is left as it is.
- **Per-file: a merge asked for from behind decides too.** A head behind a version that carries an open conflict,
  merged with a per-call strategy, fast-forwarded and decided nothing; it now writes that decision on top of the
  version, as §5 reads.

## A version asked for by name is served, and the revision types are checked against the specification (2026-12-17)

- **`fetch` serves a version listed in `frontier` even when it is behind `since`** (the following proposal's
  Amendment 16, ahead of its fold), and the walk from it still stops at `since`. A follower that holds a version but
  not its history can now ask for one missing ancestor without fetching the whole history again. `since` excludes a
  version by ancestry only, as this peer already read it.
- **The published `fetch-params`, `pull-params` and `merge-params` types now match `EXTENSION-REVISION` 3.21.** `since`
  is declared as a list and `frontier` exists. The operations already behaved this way; only the published types, and
  so their hashes, lagged. A new conformance test compares every `system/revision/*` type in the specification with
  the one this peer publishes, field by field. It found 34 further differences, not yet traced, which it holds as a
  list that may only shrink.

## A merge decides from content, a criss-cross merges against a virtual base, and `since` is a list (2026-12-17)

- **`EXTENSION-REVISION` 3.21 is built.** Wherever a merge chooses between the two sides' entities at a path, it
  reads the two entities and never the versions they came in: the one with the smaller content hash keeps the path
  under `keep-both`, is bound at an unresolved conflict, and is what `target-wins` takes. Peers that meet the same
  concurrent writes through different merges now keep the same entity, which three or more peers following each other
  need to reach one state.
- **On a criss-cross the merge base is a virtual base** built from the common ancestors, taking only what one of them
  changed and deciding nothing itself, so two sides that resolved a conflict alike no longer meet it again.
- **A delete against an edit left open keeps the edit** visible at the path, as a question for a person, instead of
  binding the deletion about half the time.
- **A merge and a checkout never overwrite a live write**: each path is checked and bound in one step, and a path
  whose live value is not the committed head's is left for the next version to record.
- **A version is placed by the content versions under it**, so a peer that has only learned more reads as ahead, not
  diverged, and `fetch`'s `since` is a list: a follower names what it holds and is no longer sent its whole history
  again after the other side's cross-link moves on.
- A per-call `source-wins` or `target-wins` now decides only paths both sides changed.

## A root's file watcher, links and empty directories, and a disk record that survives a restart (2026-12-16)

- **`host/filesystem:watch` is built** (EXTENSION-HOST-FILESYSTEM 0.5 §4.5, §6), on Linux through inotify. Starting
  it binds what a root already holds and then binds each change on disk within its debounce window. The watcher
  unbinds a file only on positive evidence: a complete enumeration of the root it was configured on, and the entity
  bound there is the one this peer saw on its own disk. So an absent or unreadable root unbinds nothing, a delivery
  that has not reached the disk is never taken for a deletion, and a scan that would unbind most of a root is held
  until the owner confirms it by name. A dropped-event overflow triggers a full rescan both ways. A directory put in
  the root's place stops the watcher until the owner configures the root again. On a host without inotify the
  operation is not offered, as the specification requires.
- **Links and empty directories are carried both ways** as the file bundle's other two entries: a link as written,
  never followed, and an empty directory where it is empty. A link synced in whose target would leave the root is
  not written, and is recorded.
- **A root's record of its disk now lives in the peer's store** and survives a restart over it: the root's identity
  as configured, pending deliveries, refusals, collisions and conflicts.
- **A `delete` through the handler now reaches subscribers**; it was invisible to followers and to sync.
- `EXTENSION-REVISION` 3.20 and `EXTENSION-HOST-FILESYSTEM` 0.5 are folded, each with an amendment this peer built
  ahead of it. The next revision amendments, how a merge orders the two sides it keeps, are not built yet.

## Host files move to `host/filesystem`, two same-root heads converge on one version, and a published root leaves out its own bookkeeping (2026-12-15)

- **Files on the host are served at `host/filesystem/{root}/`** (EXTENSION-HOST-FILESYSTEM 0.4), replacing
  `local/files`. A file is bound as a file-bundle entry — its bytes and whether it runs — so the same bytes are one
  entity whoever wrote them. A deletion arriving from another peer moves the file to the root's trash instead of
  removing it, and only when the disk still holds what was deleted. The operating system refusing an access is
  answered as a refusal, never as "not found". Names are compared NFC-normalized; an exclusion list keeps paths and
  name patterns out of every root. (The platform file watcher, `watch`, followed on 2026-12-16.)
- **Two peers whose heads share one root merge into one version named by what is under them**, so two peers
  following each other settle instead of minting versions without end.
- **A request asking above a peer's default is read at the default**, and a content-store query this peer cannot
  answer is `501 unsupported_scope`.
- **Tracked and published roots leave out `system/history/`, the tracked roots, and the published root with its
  signature**, so a history write no longer moves a peer's published root.

## A grant grants what each of its entries grants, REVISION 3.18 is checked row by row, and a file root never reaches the peer's key (2026-12-14)

- **Which grant entry applies is now the first that admits the request.** A capability with several entries that
  cover one access used to be decided by the first that covered it, so an entry granting less hid a later entry
  granting the access. Queries, evaluations and substitute consults now take the first entry whose terms admit what
  the request asks, and its terms apply whole. A query names its own scope (`tree` or `content_store`), and an
  evaluation names whether it wants the content store; neither is decided by the grant any longer. A delegate can no
  longer gain reach by adding a constraint, so a limit above this peer's default reads as the default.
- **REVISION 3.18, TREE 4.20 and CONTENT 3.10 are checked against the folded text.** Four places differed and moved:
  a transcription now compare-and-swaps head and answers `stale_local_head_retry` when another writer moved it, and
  binds only paths that still hold the replaced head's value, so an uncommitted edit survives a merge; an apply
  interrupted and then overtaken by another write is abandoned rather than completed over it; `fetch` pages by the
  frame in an order where no page repeats a version, and serves a history that has no head; and a fast-forward over
  a merge of this peer's own head now records this peer's conflicts there.
- **Security: a `local/files` root never reaches the peer's own state.** A root over a home directory served the
  peer's identity key. A root is now configured only once the peer has declared where its state lives, and every
  operation refuses that state as it refuses a path outside the root.
- **A dial names its peer.** `Connection.connect` refuses a dial that neither names the peer nor decides on the one
  that answered. A stored handler that declares a grant scope and holds none is refused `403`, and a peer no longer
  publishes a `system/signaling` manifest unless it runs that node.
- **Not built here:** `host/filesystem` and `host/process`, the extensions that supersede `local/files` and add
  process control. Their conformance rows fail against this peer until they are built.

## Closing a session this peer opened answers what it already accepted, and three background writers run under their handler's grant (2026-12-13)

- **Closing a session this peer opened is now orderly.** NETWORK `close` refuses new requests on the session with
  `503 session_closing`, answers the ones it had already accepted, and then ends the session with the core's `CLOSE`.
  It used to cut off a request the other end had sent back over that session, which reached its caller as
  `connection_broken`. When the other end closes first, this peer now answers what it accepted and sends its own
  `CLOSE`, where before the other end saw a truncated session. `close` no longer sends the retired `connect` `close`
  request.
- **IDENTITY never removes a quorum's own statement.** A `quorum-publish` that does not verify still seeds nothing,
  but it stays where it was bound, since it may verify once the identity it names arrives. IDENTITY's own grant no
  longer reaches any quorum path.
- **The tree's root tracker and CONTINUATION's housekeeping write under their handler's grant.** The root tracker
  writes under the tree handler's grant, which covers `system/tree/root` and beneath and nothing a caller names.
  CONTINUATION's sweep of expired join rounds and its collection of old chain-error markers write under
  CONTINUATION's grant, never on the authority of the request that triggered them.

## Two peers merging one pair of revision heads choose one base and one rule, and a shallow history is never merged on a guess (2026-12-13)

- **One merge base, the same at every peer.** The base of a merge is now the smallest-hash version among the most
  recent common ancestors. Before, it was the first common ancestor a walk happened to meet, so two peers could merge
  one pair of heads against two bases.
- **A merge that cannot see enough history says so.** Where a fetched history is cut short and the cut could hide the
  answer, `merge` and `find-ancestor` answer `409 shallow_history`, naming the version whose parents are missing.
  `pull` fetches those parents from the remote and merges again. If the remote does not serve them, it answers `502
  incomplete_walk`.
- **A shared folder's merge rule travels inside it.** A `.merge-rule` record in the merge base now decides how
  conflicting paths merge, before any peer-local configuration, so two peers configured differently produce one
  version. A record entry naming a handler is ignored: a record is data another party may have written. `keep-both`
  can now rank the two sides by a declaration stored beside each entry.
- **Peer-local merge configuration now applies under every prefix.** A configured pattern was compared with the full
  path rather than the path within the versioned prefix, so it matched nothing under any real prefix.
- **`pull` can reach a remote again.** The revision handler declares its outbound `fetch` at every peer, as the
  specification now says, so this peer's own checks no longer refuse a `pull` before it is sent.
- **A stored continuation or computation loses its authority as soon as anything rewrites it.** Rebinding an older
  copy after it was decremented, replaced or removed no longer brings its authority back.
- **A request that arrives past the continuation chain-depth limit is refused `429 bounds_exceeded`** at the dispatch
  layer, as well as inside the continuation handler.

## A closing peer says what it did not admit, and two peers merging one pair of heads agree (2026-12-11)

- **A peer that is closing now tells its callers what it did not admit.** A request that reaches a closing session is
  refused `503 session_closing`, signed and naming the request, so the caller can send it again elsewhere. The peer
  still answers every request it admitted and closes the session only once none is left. `entity-core start` closes
  its sessions this way on SIGTERM, SIGINT or the end of its lifetime.
- **Two peers merging the same pair of revision heads now compute the same version in more cases.** A three-way merge
  now combines two changes to different fields of one entity instead of reporting a conflict. `keep-both` merges field
  by field first, and names its kept copy so the file keeps its extension. Its name is now derived the way other
  implementations derive it; before, this peer's name differed from theirs, so the same merge produced two versions.
- **`push` answers `501`**: it cannot send to a remote yet, and it used to answer that it had pushed.
- `system/attestation:supersede` and `:revoke` answer their own result types, as the specification defines them.

## Code a handler runs writes only what that handler's own grant covers (2026-12-11)

Every hook, sweep, timer and recovery a handler runs now writes under that handler's own signed grant, checked at the
write, and never as the peer. Before this, such code wrote with no authority checked at all, often triggered by data
another party sent. Each built-in now declares the grant its own code needs, and nothing wider.

- **Security:** IDENTITY's handling of arriving statements, its revocation sweep and its configuration cascade; ROLE's
  exclusion sweep; REVISION's automatic versioning; the clock, the history recorder, the subscription engine's loss
  markers and terminations, compute's freeze, and discovery's candidates. A write outside the handler's grant is
  refused and nothing is written.
- **Security:** an extension's own dispatch runs under the handler it acts for. It used to run under a full-access
  grant of the peer's.
- **Security:** finishing an interrupted revision apply runs under the capability the apply ran under, kept in its
  record and checked again. When that capability has been revoked, or does not cover a path, nothing more is
  applied. The record is now the `system/revision/applying` type the specification names.

## A record the peer did not write through its own operation runs nothing, and a role definition mints nothing (2026-12-11)

The next round's rulings for this peer, built ahead of their fold. Each change is listed with what a caller must do in
`CHANGELOG.md` under `[Unreleased]`.

- **Security: a role definition or assignment written directly into the tree no longer mints capabilities** for every
  assignee. Only the role operations mint, each under its caller's capability.
- **Security: a continuation, a compute installation record, an unfinished-apply record or the identity configuration
  acts only if the operation that validates it wrote it.** One written directly into the tree, or arriving by sync,
  runs, mints and anchors nothing.
- A refused `define`, `delegate` or `configure` is refused before anything is written; a failed `pull` names which
  party failed; a file root this peer's grant does not cover is not mounted; three answer codes moved to the rulings
  (`deliver_token` typing, a non-string `key_type`, the validation depth).

## The peer's own act ends at its own dispatch, a resume delivers only where it may, and a dial names its peer (2026-12-10)

The rulings on the security batch's readings, built with the amendments that carry them: core `-C` Amendment 7, `-M`
Amendment 2 and `-N` Amendment 1, and Amendment 1 of the COMPUTE and CONTINUATION drafts. Each change is listed with
what a caller must do in `CHANGELOG.md` under `[Unreleased]`.

- **Security: only the dispatch the peer itself makes is the peer's own act.** A handler the peer started (a timer, a
  hook, startup work) is checked under its own grant, or the capability it supplies, on everything it dispatches.
- **Security: on a connection this peer dialed over `plain`, a request with no `expires_at` was served**; it is refused,
  as on connections this peer accepted. Requests this peer sends back over a session another peer opened now carry one.
- **Security: `system/attestation:supersede` no longer reveals which attestations this peer holds.**
- **A handler registered under a revoked capability answers `403`**; the catch-all storage handler answered `501` in
  its place, and the revocation was never read.
- **A resume or install that would deliver to another peer's inbox is `400 missing_deliver_token`**, judged before
  anything is consumed; a resume takes only a well-formed suspended entry; a result's delivery token carries the
  caller's delegation limits; and a suspension names whoever began the chain.
- **`system/role` and IDENTITY controller capabilities pass on no more than the caller's capability could.**
- **`system/type:validate` counts 64 levels as specified**, and names `extends` when a definition's parent does not
  resolve. Type comparison no longer hangs the peer on a cycle of unnamed types.
- **A closure inside a captured record or array keeps its authority**, as one bound directly does.
- **The SDK's `connect` and the CLI name the peer they dial**, or decide on the identity that answered and say so.
- **Measured with the Go implementation's cross-implementation validator**: every row this round adds or moves passes. Pass 1 at SHA-256
  **`2062 · 2043 P · 17 W · 0 F · 2 S @ sha256:ff20a00f…26ae`**: one skip is the declared §3.3 row (`SA-PY-36`); the other is
  a new row whose control cannot be built at a peer with a catch-all storage handler, reported to the validator's
  maintainers. Every other pass that runs for this peer exits 0.

## Content v3.9, a sub-dispatch checked under its own authority, and a mint that passes on no more than it holds (2026-12-09)

Entity Core Protocol 0.8.4.15 with `EXTENSION-CONTENT` v3.9 built ahead of its fold, the core proposals `-M` (with its
Amendment 1) and `-N`, and the COMPUTE and CONTINUATION drafts. Each change is listed with what a caller must do in
`CHANGELOG.md` under `[Unreleased]`.

- **Content v3.9: every blob hash changes once.** A blob carries its chunk `sizes`, and every producer writes FastCDC
  at 1 MiB, so the same bytes are the same blob whoever writes them. The chunker check set's ten-megabyte cases give
  the same blob hashes as the Go implementation, which shares no code with this one, and the two exchange blobs on the
  wire. `local/files:get-request` serves only what the request's path holds.
- **Security: an in-process sub-dispatch is checked under its own authority**, never the capability of the caller that
  started the chain. A handler serving a broader caller could act with that caller's authority on paths its own grant
  did not cover.
- **Security: a mint at a caller's request is judged as a delegation** from the capability presented, so
  `no_delegation` and an exhausted delegation depth bind `request`, `configure`, `register` and the handshake.
- **Security: a compute closure's authority follows the road it came by**, not its bytes; a closure read from the
  tree that matched one the evaluation built ran with the caller's authority.
- **`resume` judges its request before it consumes the suspended entry**, keeps the suspended chain, and mints its
  delivery token first; **`inbox:receive` stores a message as it arrived.**
- **`system/type:validate` fails closed past its depth bound** and names its fields as `-M` Amendment 1 does.
- **`open_connection_only` is no longer part of the protocol** (0.8.4.15). This peer keeps the mode as its own policy.
- **Measured with the Go implementation's cross-implementation validator** on its batch check set: exit 0 at SHA-256,
  pass 1 **`2045 · 2027 P · 17 W · 0 F · 1 S @ sha256:d753dfd3…80da9b`**; at SHA-384 the format, security,
  content and local-files categories and the two-peer content row pass. The skip is the declared §3.3 row (`SA-PY-36`).
- **The unit suite is a minute faster** with 241 more tests: source-scanning tests share one parse of the tree.

## Entity Core Protocol 0.8.4.13, and a `put` answers the hash it bound (2026-12-09)

Entity Core Protocol 0.8.4.13 with `EXTENSION-COMPUTE` 3.41, and the core proposals `-L` and `-M` built ahead of their
fold. Each change is listed with what a caller must do in `CHANGELOG.md` under `[Unreleased]`.

- **`system/tree:put` answers the hash now bound at the path** as a `system/hash`, `ZERO_HASH` after a removal.
- **`system/type:validate` checks members declared as a record, a collection, a union or a primitive-extending type**,
  and names the top-level member of a nested failure.
- **A response to a request authored by someone other than the session's peer carries this peer's `system/peer`**, and
  a forwarded response is verified under the carried identity whose `peer_id` is the request's `audience`.
- **A `params` under a hash format this peer does not run is `400 unsupported_content_hash_format`**, and a `peer_id`
  naming a key type above 255 decodes and is `400 unsupported_key_type`.
- **`resume` and `abandon` follow `EXTENSION-CONTINUATION` §3.7 and §3.8**: `resume` re-issues the suspended request
  with its resource under the request's `bounds` and answers that dispatch's response. A dispatch with no authority
  can no longer resume, abandon, or run a configured merge handler under a handler's own grant.
- **Compute code read through the tree can no longer resolve, by hash, a scope the evaluation captured with authority.**
- **Measured with the Go implementation's cross-implementation validator** on its round check set: exit 0 at SHA-256,
  pass 1 **`2006 · 1988 P · 17 W · 0 F · 1 S @ sha256:3e4b095f…226f5d`**. At SHA-384 the only failures are three
  rows the validator itself cannot build at that format; the skip is the declared §3.3 row (`SA-PY-36`).

## A forged response no longer ends a wait, an oversize frame no longer ends a session (2026-12-09)

Fixes found by the Go implementation's cross-implementation validator at its newest check set, which added nine
checks. Each change is listed in `CHANGELOG.md` under `[Unreleased]`.

- **A response is accepted only if it passes the caller's test on every connection.** Responses to requests this peer
  sends back over a session the other end opened were matched by their `request_id` alone, so a forged, unsigned
  response was accepted. One function now applies the test everywhere, and a test refuses any second one.
- **An oversize frame is answered `413` and the session continues**, so requests already in flight on it are
  answered. It was answered and the session closed.
- **`system/capability:revoke` judges a malformed `token` `400 invalid_params`**, as it judges any other parameter.
- **Two grant readers that read every constraint key as declared when handed a context with no resolver now read
  none**, and compute's re-evaluations read the same declarations `install` did.
- **Measured with the Go implementation's cross-implementation validator** at both content-hash formats: exit 0 on every pass that measures this peer. All-surfaces pass: **`1990 · 1971 P · 18 W · 0 F · 1 S @ sha256:0fcc138e…0e230`** at SHA-256 and `1972 P · 17 W` at SHA-384 on the same check set (the one extra warning is a timing signal under host load). The one skip is the declared §3.3 row (`SA-PY-36`).

## Code that arrives as data runs with no authority, a handler runs the body it registered, and Entity Core Protocol 0.8.4.12 (2026-12-08)

The batch that closes the post-0.8.4 round: Entity Core Protocol 0.8.4.11 and 0.8.4.12 with `EXTENSION-NETWORK` 1.25,
and five drafts built ahead of their fold. Each change is listed with what a caller must do in `CHANGELOG.md` under
`[Unreleased]`.

- **Compute code that arrives as data runs with no authority.** An installation re-evaluates the expression it
  audited at `install`, and freezes with `root_expression_changed` if its root is rebound. An expression read through
  `compute/lookup/tree` runs in an empty scope with no authority, and a closure's body runs with authority only if
  the evaluation built it or reached it by hash. Recursion through a tree path stops working; recurse by
  self-application.
- **An entity-native handler runs only the expression `register` recorded.** Rebinding its `expression_path` makes
  the next dispatch `403 permission_denied`; registering again changes the body.
- **A capability's unreadable delegation caveat restricts only delegation from it**, and a chain is judged in one
  order, so a chain with two faults gets the earlier one's code.
- **A grant entry carrying a constraint its handler does not declare authorizes nothing at any check made from it**,
  not only at dispatch. Twenty-four checks made on a handler's behalf read such an entry as unconstrained; a test now
  refuses any new one that does.
- **A failed send answers `connection_broken` or `recv_timeout`**, and is never sent again on the dispatcher's own
  initiative. A trie key is routed by its own bytes, with no Unicode normalization.
- **Measured with the Go implementation's cross-implementation validator** on the batch's check set, at both
  content-hash formats: exit 0 on every pass that measures this peer. All-surfaces pass: **`1981 · 1963 P · 17 W · 0 F
  · 1 S @ sha256:2bbcdc82…bf88`** (the check-set digest), identical at SHA-256 and SHA-384, the check set the Go
  implementation reports. The one skip is the
  declared §3.3 row (`SA-PY-36`).

## A dispatch that may not open a connection, and Entity Core Protocol 0.8.4.10 (2026-12-08)

Built ahead of its adoption into the specification, from the post-0.8.4 core proposal `-I` and its `EXTENSION-NETWORK`
companion; the protocol text moves once two implementations agree. Each change is listed with what a caller must do in
`CHANGELOG.md` under `[Unreleased]`.

- **A dispatch can be marked so that it opens no connection.** Work a timer starts, such as keeping a folder in sync,
  must not dial every peer it reads from each time it wakes. A marked dispatch reaches a remote peer only over a
  session already open in either direction, including one that peer opened to this one, and otherwise fails
  `503 no_open_connection`. It dials nothing, writes no peer status and arms no retry. Every sub-dispatch it causes
  here carries the mark, an extension's remote leg included, and the mark is never sent, so a peer serving a marked
  request is not restricted by it. Start one with `EntityClient.open_connection_only()`.
- **A failed send under the mark is still a failure.** The peer is marked `suspect` as for any dispatch, and the retry
  that follows uses only an open session, so it refuses rather than dials.
- **`allowances.content_store_access` is carried only by the value `true`.** Any other value let a compute evaluation
  resolve any hash in the content store.
- **Entity Core Protocol 0.8.4.10** adopts the post-0.8.4 rules this implementation built over the last week
  (`-F`, `-G`, `-H` and the compute correction). Nothing here changed for the adopted text; three of its rulings are
  now each held by a test.
- **Measured with the Go implementation's cross-implementation validator** at SHA-256, with the new rule's checks
  turned on: exit 0 on every pass that measures this peer. All-surfaces pass: **`1974 · 1951 P · 22 W · 0 F · 1 S @
  sha256:5209093b…cab0`** (the check-set digest), the check set the Go implementation reports. Both checks for the new
  rule pass, over TCP and over the `plain` binding. The one skip is the declared §3.3 row (`SA-PY-36`).

## A revoked compute installation stops, a query reads each result as a tree read, and a withdrawal names what it can (2026-12-08)

The last step of the post-0.8.4 core round before its rules are adopted into the specification. Each change is listed
with what a caller must do in `CHANGELOG.md` under `[Unreleased]`.

- **A compute installation stops when its capability is revoked.** Before each reactive re-evaluation, the
  capability the installation was made under is checked: held, every link a capability token within its validity
  period, none revoked, and the record of its root still held. If any check fails, the result path gets
  `installation_grant_invalid` and the installation is frozen. Only expiry was checked before, so a revoked
  installation kept reading and writing.
- **A compute installation stores the capability token the installer presented**, and `install` with none is
  refused. Its re-evaluation budget is the `system/compute` limit of the grant that authorized the `install`.
- **A query reads each result as a `system/tree` read.** A caller holding a query grant over a path and no tree read
  there was given the results.
- **`Peer.issued_roots_for` returns every root it can judge, and says what it could not.** It reads the authority this
  peer stores (handler grants, policy entries and identity configuration, in its own namespace), not every entity
  that carries a `minted_under` field, and returns `IssuedRoots(roots, unjudged)`. A withdrawal is complete only
  when `complete` is true. One unreadable entry no longer hides every other root.
- **The creator-authority check refuses a chain with a link of another type**, at continuation install, subscribe and
  compute's audit of embedded capabilities, and stores nothing. A subscription's stored capability is checked the
  same way before each delivery.
- Confirmed, with tests: a `register` a handler makes on its own behalf is bounded by that handler's grant; a policy
  entry bound to content this peer does not hold grants only the floor; a dead entry's `ttl_ms` that does not decode
  is absent; a revocation marker survives every housekeeping this peer runs.
- **Measured with the Go implementation's cross-implementation validator** at the round's oracle, at both
  content-hash formats: exit 0 on every pass that measures this peer. All-surfaces pass: **`1972 · 1949 P · 22 W · 0 F · 1 S @
  sha256:fab7e8e5…bedeea6`** (the check-set digest), identical at SHA-256 and SHA-384, on the same check set the Go
  implementation reports at that oracle. The one skip is the declared §3.3 row (`SA-PY-36`).

## The post-0.8.4 core round: a new token revokes nothing, and six smaller rules (2026-12-07)

Built ahead of their adoption into the specification, from five post-0.8.4 core proposals; the protocol text moves
once two implementations agree. Each change is listed with what a caller must do in `CHANGELOG.md` under
`[Unreleased]`.

- **A newly minted handshake token revokes nothing.** One identity may hold several live tokens: a second connection
  no longer ends the first, a `renew` on one connection has no effect on another, and what a peer registered or
  configured under an earlier token keeps working. To withdraw a peer, an operator changes its policy entry, then
  revokes every token `Peer.issued_roots_for` names for it: every root this peer issued to that identity, found
  through its issuance records, whichever operation minted it.
- **`connect:renew` stays as 0.8.4 has it**: empty params, no signature. A signed `renew` was built in the previous
  step of this round and has been withdrawn with the rule it protected.
- **A handler registered under a token survives that token's issuance record being dropped**, as a policy entry
  already did; revoking the token ends both.
- **A capability's time bounds are judged in one order:** created in the future first, then an empty interval, then
  not yet started, then expired.
- **`request` and `delegate` refuse a token that would be born expired**, and store nothing.
- **Tree listings show deletion-marker bindings** like any other binding; deletion is `put` with `null`.
- **A single resource target ending in `/` is refused** by every operation that requires a resource.
- **A signature under a key type this implementation does not verify is `400 unsupported_key_type`**, at a request's
  author and at a delegation link's granter.
- **`system/type:validate` reads `type_name`.**
- **A grant whose `peers` scope does not include this peer authorizes none of this peer's paths**, at every listing,
  bulk read and extension path check, and at the query and substitute handlers' choice of grant.
- **A withdrawal also names the tokens stored handlers, policy entries and identity configuration rest on**, so a
  dropped issuance record no longer hides one; and every reader of such an entry checks every link of its chain.
- **Measured with the Go implementation's cross-implementation validator**, at the round's oracle, at both
  content-hash formats: exit 0 on every pass that measures this peer. All-surfaces pass:
  **`1964 · 1943 P · 20 W · 0 F · 1 S @ sha256:c04b2288…7c1e`** (the check-set digest) at SHA-256, and
  `1964 · 1942 P · 21 W · 0 F · 1 S` on the same check set at SHA-384, whose extra warning is a timing row. Every row
  this round adds passes at both, including on the `plain` binding. The one skip is the declared §3.3 row
  (`SA-PY-36`). Not run: `tls13`, which this peer does not have.

## Entity Core Protocol 0.8.4: conformance sign-off, and 0.11.0 released (2026-12-03)

- **This implementation conforms to Entity Core Protocol 0.8.4**, the text whose
  `ENTITY-CORE-PROTOCOL.md` has sha256
  `79f84bb1b76d3e05dfbba9690b745bda845f9965eab1fa6cb2d9e35157548668`. Measured with the Go
  implementation's cross-implementation validator at **both** content-hash formats, SHA-256 and
  SHA-384: **exit 0 on every pass that ran at each**. Pass 1 reads
  **`1957 · 1933 P · 23 W · 0 F · 1 S @ sha256:1be2486c…`** (the check-set digest), identical at
  both formats. The one skip is declared: the §3.3 row that needs an unregistered path cannot
  run against a peer that registers a catch-all handler, and §3.3 requires a declared skip there
  (`SA-PY-36` in `docs/SPEC-AMBIGUITIES.md`). Not run: the passes that need the protocol repository beside the
  validator, and the `tls13` pass, because this peer has no `tls13` binding.
- **A refused session ends within 12 s of the connection being accepted**, even if the other end
  stops reading. Before a session is established, only the first `authenticate` is answered,
  and a refused one is followed by `CLOSE`.
- **0.11.0 is released** as `v0.11.0`: every `pyproject.toml` moved to 0.11.0, the changelog entry
  carries its breaking summary, and the files the release removes are listed in `.release-removals`.

## A hash read returns the hash itself, overlapping `maintain-peer` calls agree, and three handshake defects are fixed (2026-12-01)

- **`tree:get` in hash mode returns the hash as a byte string**, the shape its declared type has. It was a one-key
  map, and that was the one failure left in the cross-implementation conformance run before the release.
- **A dial gives up after one 10 s bound in total**, however many transport profiles the other peer lists.
- **Overlapping `maintain-peer` calls for one peer give the answers they would give one at a time.** Callers that
  waited on a failed first connection were told it succeeded. They now get the same `502` as the first caller.
- **Three handshake defects, found by an independent conformance suite, are fixed:** an empty `plain`
  message, a mis-filed entry in the opening `authenticate`, and an opening `authenticate` carrying authoring fields
  were each answered the wrong way.

The containerized suite is green: 6928 passed, 81 expected skips. One earlier run failed one row, a shutdown
test that races the peer's startup; that race is in the CLI's start-up order, predates this round, and is open.

## Every listed signer is checked, a storage failure ends no subscription, and a registered handler's whole chain is re-read (2026-11-30)

- **A multi-signature root is judged on every signer it lists.** A signer under a hash format this peer does not run
  is refused wherever it appears in the list. It was admitted when listed after enough valid signatures.
- **A subscription survives a storage failure.** If the liveness check cannot read what it needs, that one
  notification is withheld and recorded as lost, and the next one is checked again. Only a revoked, expired or
  no-longer-held capability ends a subscription.
- **A handler registered under a caller's token stops when any link of that token's chain expires**, or when the
  record of its root's issuance is gone. Only the token itself used to be checked.

The containerized suite is green: 6904 passed, 81 expected skips. The cohort's conformance validator passes this peer
at both hash formats, with no failures.

## A request is judged on what it carries, and restrictions no reading drops (2026-11-30)

- **A request's capability chain is read only from the request.** A peer that holds a link or a signature no longer
  admits a request that did not carry it, and no refusal depends on what the store holds. The same applies where an
  extension checks a capability embedded in written data (continuation install, subscribe, compute install). The
  SDK's `subscription.subscribe` takes `carried=` for the token and its chain.
- **`put` with `expected_hash: null` is create-only.** It overwrote. The zero hash has exactly one spelling, and any
  other value that is not a well-formed hash is refused `400`.
- **Restrictions closed:** a mistyped delegation caveat denies the link; `configure` writes only the entry its caller
  is authorized for; an undeclared constraint is skipped in listings and resource checks too; `max_scope: []` serves
  no one; `hash_formats: []` and `key_types: []` are refused.
- **Before a session is established only an `authenticate` is answered**, and everything else ends the connection
  with no byte. A message that fails protection on an established session also ends it with no byte.
- **A failed handshake mint changes nothing**, and **an outbound dial gives up after 10 seconds** instead of holding
  every later dial behind a silent peer.

The containerized suite is green: 6897 passed, 81 expected skips. The cohort's conformance validator passes this peer
at both hash formats, with no failures.

## `once` is no longer part of the protocol (2026-11-28)

- Protocol 0.8.3.40 removed `once`. An EXECUTE carrying it is now executed like any other, and the same request sent
  again is executed again. This peer used to refuse it (`501`, or `400` without a deadline or an author).
- A `connect:renew` or `connect:ping` carrying `once: true` is served. It used to be refused `400`.
- The published `execute`, `hello` and `authenticate` types no longer declare `once` or `once_max_ms`.

The containerized suite is green: 6862 passed, 81 expected skips. The cohort's conformance validator passes this peer
at both hash formats, with no failures.

## One identity holds one live handshake token, however its sessions interleave (2026-11-28)

- When this peer records a fresh handshake token for a remote identity, at `authenticate`, at `renew` or at a dialing
  peer's grant, it revokes every live token it has recorded for that identity, in the same step. Two handshakes
  racing for one identity cannot both end with a live token. This already held, but only because nothing in that code
  path waited. A test now fails if that changes.
- A handshake token whose record cannot be written is not delivered, and it is revoked.
- `system/tree:put` refuses a resource with two targets or a pattern, which it used to write with `200`.

The containerized suite is green: 6866 passed, 81 expected skips.

## A response that reaches the frame budget defers the rest, and `missing` means only *not served* (2026-11-27)

- Revision `fetch-entities` now stays within the connection's frame budget. Content `get` and `fetch-entities` list
  what did not fit as `deferred`, for the caller to ask for again. `missing` holds only hashes this peer does not serve.
- An entity too large by itself for the connection is listed as `too_large` instead of being sent in a frame the
  receiver would refuse.
- A compute subgraph with no sealed data hashes no longer carries an empty `authorized_data_hashes` list.
- The conformance `dispatch-outbound` handler accepts a delegated credential's parent links.
- Four published type definitions now match the specification: `compute/error`, `system/delivery-spec`,
  `system/protocol/execute/response` and `system/peer`.

The containerized suite is green: 6856 passed, 81 expected skips.

## A result reaches the peer that asked for it, a renewal cannot be replayed, and a cut-short fetch is finished by asking again (2026-11-26)

- A result requested with `deliver_to` another peer's inbox is delivered under that peer's delivery token and spends
  no handler grant. It used to be refused before it left, which kept a two-way folder sync from delivering one way.
- A registry renewal carries the same replay defence as a registration, and a binding's `transports` must be byte
  strings on every path that writes them.
- `pull` and the content closure finish a fetch that the responder cut at its frame budget, and stop with
  `entity_too_large` on an entity too large for the connection rather than retrying it. The responders are next.

The containerized suite is green: 6832 passed, 81 expected skips.

## A synced folder binds the person's file record, and a continuation runs only on its armer's authority (2026-11-25)

- File sync (LOCAL-FILES L-1/L-2) is built. A mapped path binds `app/files/file`: its bytes, its size, a media type
  only where the writer declared one, and the writer's time. Re-reading or re-saving unchanged bytes binds nothing.
- A continuation installs only on a token granted to its armer, or to this peer by its armer. The armer's own token
  now installs at a local target, and a third party's is refused at every target.

The containerized suite is green: 6818 passed, 81 expected skips. What is left for the release is the cohort's full
run at each seat's commit.

## A forward step's refusal reaches its `on_error`, under the step's own authority (2026-11-25)

- A forward continuation whose target refuses it now tells its `on_error`, where it used to tell nothing at all.
- That delivery runs under the continuation's own `dispatch_capability`, not under the continuation handler's
  authority, which could reach any inbox on the peer.
- An `on_error` delivery answered with an error is now recorded as a lost error.

The containerized suite is green: 6803 passed, 81 expected skips. The capability-model rework proposed for the cohort is
not being built before the release. Next: file sync only.

## A synced file is written even when its chunk size cannot be computed, and a dialer grants the peer it dials (2026-11-25, later)

- A local-files sync write whose incoming blob declared an unusable chunk size was silently dropped. It is now written,
  and the re-check chunks with the blob's own method.
- The chunkers refuse sizes outside their domain instead of looping or computing an undefined answer.
- A peer about to present a credential no longer refuses it by its own clock; the receiving peer decides.
- A serving peer now grants the peer it dials, in the handshake.

The containerized suite is green: 6799 passed, 81 expected skips.

## A history serves only what its reader may read, and a version operation writes only what its caller may put (2026-11-25)

The last fixes before the tag. Each was found by another implementation reading this one's source, and none was
visible to the frozen conformance set:

- a root-wildcard grant (`/*`) with an exclude now refuses the pattern that spans the exclude;
- a revision trie node is served only to a principal who may read every binding under it;
- a `pull` or client-mode `fetch` admits the tries of every version the new reference reaches, ancestors included;
- client-mode `fetch` is authorized as `pull`, and a remote must be a peer id;
- merge, pull, checkout, cherry-pick and revert check `put` on every path they write, and fail whole before anything
  moves;
- a pull's merge step is authorized as the pull;
- `unassign` writes the revocation marker before it removes the assignment.

The containerized suite is green: 6762 passed, 81 expected skips. The cross-implementation re-run is the next
measurement.

## A subscription delivers under its deliver token, a replaced handshake token is revoked, and a peer builds only on roots it computed (2026-11-24)

The cohort re-froze its subscription checks so they test the delivery rule rather than the shortcut every
implementation had built. This peer now passes the re-frozen set.

| area | what changed here |
|---|---|
| **subscribe** | Checks that the inbox's peer minted the deliver token for this peer, and nothing about what it covers. A correctly written token is no longer refused, and a token the subscriber minted for an inbox on this peer is |
| **delivery** | Every notification is sent under the deliver token. A delivery into a local inbox is verified the way an arriving request is. It used to run under a full-access grant of this peer's own, with whatever operation the subscriber named |
| **delivery failures** | Every terminal failure binds its `lost` marker. None did, because the binder failed before it wrote |
| **handshake tokens** | A token that a fresh authenticate, renewal or reciprocal grant replaces is revoked, so a remote holds at most one live one. A renewal under unchanged policy hands back the token the holder already has, so it revokes nothing |
| **published roots** | The republisher, the manifest route, the closure scope and the tree root tracker trust only a root this peer computed, never whatever another writer bound at the path |
| **format at two more sites** | The conformance re-entry handler and the resolver-config write verify a carried hash under its own format, and the resolver-config read returns the stored entity unchanged |

**Still open:** a result delivered to a *remote* inbox by a request's `deliver_to` is still sent under the
connection's grant rather than the deliver token. Both are credentials the inbox's peer minted, and the inbox's peer
judges either on arrival.

## A SHA-384 peer speaks the connection's format: its authenticated requests verify again (2026-11-22)

The cohort's check set added a pass that runs this peer at a SHA-384 home against a SHA-256 client, so the
connection's negotiated format differs from the peer's own. Every other pass runs one format everywhere, where the
two are the same byte. It found four defects here, all fixed, and the frozen check set now passes at both formats
with no failures except the two rows that need carried admission.

| area | what changed here |
|---|---|
| **authenticated requests** | A SHA-384 peer signed each request's root re-hashed under its own format, so every authenticated request it sent on a SHA-256 connection was refused `401`. It now signs the root's own hash |
| **responses** | Responses and their signatures are authored under the connection's format, not the peer's |
| **`authenticate`** | Sent at the SHA-256 floor, its root included. A supported non-floor `authenticate` is refused `400 invalid_request` |
| **`capability:request`** | The token minted for a remote caller is authored under the caller's connection format |

**Still open:** a continuation's cross-peer result-delivery token is minted under the peer's own format. The ruling is
that it takes the format of the connection it is handed over on, built after the next release.

**Found on review and fixed, 2026-11-23:**
- **An absent capability no longer reads as the peer's own act.** A dispatch carries its origin, and one with no
  capability that the peer did not start itself is refused.
- **A local-files reverse write admits only what its writer supplied or can read.**
- **A deposited carried request is admitted and executed** as its author's request, not filed.
- **A capability chain received in one format is kept under its own hash**, so a peer whose home format differs from
  the connection's finds it again.

## Measured at both hash formats: a reference write stops disclosing the head, and SHA-384 sessions and reads are fixed (2026-11-22, later)

Measured against the cohort's frozen conformance check set at **both** content-hash formats. Every pass that runs here
has the check-set digest the other implementations measured, and there are no failures at either format except the
two rows that need carried admission.

| area | what changed here |
|---|---|
| **REVISION `create`** | `branch`/`tag` `create` with no source answers `version` only to a caller that may read the history. It returned the head to anyone |
| **TREE `extract`, REVISION `fetch-diff`** | a leaf entity this peer does not hold is `502 incomplete_walk`, never left out of the bundle. `fetch-diff` checks only leaves it would carry |
| **SHA-384 sessions** | a SHA-384 peer reuses a connection's capability on reconnect, as SHA-256 peers already did |
| **SHA-384 http-poll reads** | a fetched entity keeps the hash it was verified by, in that hash's format, so a SHA-384 peer resolves peer-issued registry names |

**Still open here:** carried admission (INBOX §3.2a); an incomplete `pull` keeps the pages it received; a REVISION
mixed node is not yet withheld whole; a subscription ended by a failed liveness check binds no `lost` marker; REVISION
`config` and `merge-config` do not yet refuse an operation that serves no principal; and three readers treat an absent
capability as the peer's own act, pending an audit.

## A grant is read one way: four confidentiality holes close, and a stored subscription is re-decided at restart (2026-11-22)

All ten of the previous round's spec questions were ruled upstream, and the rulings, with the third amendment to the
proposal that a binding admits only what its caller supplied or could already read, are built here.

| area | what changed here |
|---|---|
| **stored subscriptions** | a record loaded at restart is re-decided from its capability (held, verified, live, the subscriber's own, granting `subscribe` over an absolute pattern); a planted record arms nothing, or arms at the level its capability earns |
| **notification levels** | two levels, `hashes` or `event`, decided under the subscription handler's own declared bound |
| **REVISION reads** | a history is read only under `get` of its prefix (`403` otherwise, before anything is read); `diff` and `status` answer per path |
| **REVISION paging** | `fetch` takes a `frontier`; *behind `since`* is every ancestor of it; `pull` follows the frontier with no page cap |
| **LOCAL-FILES content mode** | a blob and its chunks are written only if supplied or bound where the caller may read them |
| **COMPUTE Tier 1** | a compute-typed entity resolves only if supplied, created by the evaluation, sealed, or bound where the evaluating grant may read it; a handler's grant must cover its own program |

**Still open here:** a deposited carried request (INBOX §3.2a carried admission) is filed rather than executed; an
incomplete `pull` keeps the pages it received rather than nothing; `extract` and `fetch-diff` omit an unheld leaf
rather than answering `502 incomplete_walk`; a REVISION mixed node is not yet withheld whole; a subscription ended by a
failed liveness check binds no `lost` marker; REVISION `config` and `merge-config` do not yet refuse an operation that
serves no principal; and three readers treat an absent capability as the peer's own act, pending an audit.

## A hash the caller names is authority to nothing, a merge is one version, and a subscriber sees only what it could read (2026-11-20)

The largest round since the signature companion: the first pass of the proposal that a content hash named in a request
admits nothing by itself, REVISION 3.17's data-loss repair, the third draft of the issuance-record proposal, and the
peer-wildcard overlap rule — every one built ahead of its fold.

| area | what changed here |
|---|---|
| **a named hash admits nothing** | CONTENT, COMPUTE, CONTINUATION, TREE `diff`/`merge`, REVISION and HISTORY serve or bind an entity a request names by hash only if the request supplied it or the caller could already read it, and a refusal reads exactly like *not held* |
| **one act, one version** | a REVISION merge, cherry-pick or revert used to record a version per binding, some recording deletions; it now records one, and an interrupted apply is completed before the prefix is served |
| **a walk that cannot finish says so** | a trie node that does not resolve is `502 incomplete_walk`, never a shorter answer |
| **subscriptions** | the pattern is the request's resource, the matcher is the core matcher, and a notification carries a hash or a path only to a subscriber whose capability would reveal it, while that capability is live |
| **issuance records, DRAFT 3** | the record check comes after revocation, and every runtime mint carries a random nonce |
| **peer wildcards** | a grant pattern beginning `/*/` now overlaps the peer it stands for, closing five admissions of an excluded path |
| **store failures** | a revocation read or marker write that fails is `500 storage_error`, never *not revoked* |

Ten places the text does not yet say what a builder needs are logged as `SA-PY-129` to `SA-PY-138` in
`docs/SPEC-AMBIGUITIES.md` and routed upstream.

## A revoked root stays revoked when its record is gone, records end, and the durability extension is retired (2026-11-19)

The second draft of the issuance-record proposal (-K), built ahead of its fold. The cohort's conformance gate passes
against this build with **0 failures in every scored pass**, including both of the gate's new -K checks.

| item | what changed here |
|---|---|
| **a revoked root keeps its code** | a root with no issuance record answered `403 capability_denied` even when this peer held its revocation marker. It now answers `403 capability_revoked` when any link of its chain is marked, on the wire and for authority a handler holds |
| **records end** | a record whose root expired more than the clock skew allowance ago is dropped when the peer starts and every ten minutes after. A root with no expiry keeps its record |
| **a failed store read is `500 storage_error`** | never a shorter listing. The in-memory tree cannot fail a read partway, so this is the channel for a backend that can |
| **EXTENSION-DURABILITY is retired** | it was deprecated upstream and no conformance check drives it. A request that still carries `durability_request` is answered as if the member were absent |

Open: one multi-peer convergence check (`bisync_a_to_b`) still warns after 30 s, as it has since 2026-11-16. Not traced.

## A root is honored only while its issuer holds its record, the sender stops judging the target's credential, and live `http` is fenced (2026-11-17)

Three post-0.8.3.33 proposals, built ahead of their fold. The cohort's conformance gate passes against this build
with **0 failures in every scored pass**, including all 15 multi-signature rows.

| item | what changed here |
|---|---|
| **-K**, losing state never widens authority | every root this peer signs is recorded at `system/capability/issued/{hex(h)}` before it leaves the peer, and root trust refuses a root with no record (`403 capability_denied`) |
| **-I**, the sender checks provenance only | on an outbound sub-dispatch, a credential the target minted is no longer judged at the sender on its own scope, expiry or revocation. The target decides on arrival |
| **the live-`http` fence** | every POST to the live endpoint answers `501 unsupported_operation`, and no live profile is advertised. `http-poll` is unchanged |

⛔ **Why -K matters at this peer.** It runs on an in-memory store with a key that persists. Before -K, a restart under
the same key lost every revocation marker and kept every signature valid, so **a token revoked before the restart was
honored after it**. Now nothing issued before a restart is honored, and its holder re-authenticates.

Defects found and fixed while building them:
- **A removal whose change cascade halted answered `200`.** It now answers `207`, as a halted write always did.
- **A connection refusal with any status but 401 or 409 was sent as `400`.** That included the handshake's
  `403 capability_revoked`. It now carries the status the refusal named.
- **A remote peer's error code was dropped** on the way back to the caller of a sub-dispatch.

Open: a recorded root stays held by its record, and the proposal gives a record no end beyond a MAY. Raised upstream,
and ruled in -K DRAFT 2: a record SHOULD drop after its root expires, and holding is intended. Built 2026-11-19.

## Stabilized on 0.8.3.33: five landed-text defects fixed, and a capability a handler holds is verified before it is spent (2026-11-15)

**This seat now targets the landed 0.8.3.33 text**, which moves no rule over 0.8.3.32. This round builds nothing from
a post-0.8.3.33 proposal.

| item | verdict here | state |
|---|---|---|
| 1: `revoke` | ⛔ unbound the target's storage path, and internal flows wrote a second marker shape | fixed: unbinds nothing; one marker writer |
| 2: auto-version delete | ⛔ a config delete recorded no deletion marker | fixed |
| 3: `pull`'s per-call rule | ⛔ dropped before `merge`; an invalid value was accepted | fixed: carried, and refused with `400 invalid_strategy` |
| 5: held capabilities | ⛔ **compute's `apply.capability` and the SDK override were spent unverified**: revoked, expired or unsigned dispatched | fixed: one kernel verifier, also used by continuation |
| 6: `marker_exists` | the landed pseudocode, and it fails closed | not a defect |
| 6: `revoke` with no caller capability | ⛔ wrote the marker unchecked | fixed |
| 4: the extension grant | half of the subscription change's Phase 2, which cannot land alone | **not built**, ruled out of the round |

`resume` and the REVISION merge dispatch keep gating on the caller's capability. Both are landed MUSTs.

**Measured:** `make test` at `e070800`: `6293 passed, 81 skipped in 155.87s`, exit 0. go's oracle has no row for items 1 or 5, so the evidence for
both is in-repo tests, each mutation-checked. The rest waits on go's *after* run.

**Owed:** a reading of `-H` DRAFT 6 against the landed text (arch's R-3), and verdicts on the 11 type-descriptor
WARNs. tls13 stays unbuilt: it is optional, and pass 8 is published as not run.

⭐ **The round's lesson: the local dispatcher checks a capability's scope and nothing else**, so every site that
spends a capability it holds has to verify it first. This is the second instance (T8 was the first). It is now a
ledger gate over every such call site.

## The `-H` review: the model holds, two of go's edits contradict each other, and the root list misses what the peer key signs (2026-11-13, core `-H` DRAFT 2)

**A design review, not a build.** The core proposal `-H` removes `request` and `minted_under`. It guards the
authority store (`policy/`, `grants/`, `revocations/`) behind a root, and closes the list of roots a peer may sign.
This seat was asked to break the design from the text. Nothing was built and nothing was driven.

- **The model holds.** No case needs `request`. Taking out both it and `minted_under` is right.
- **go's two central edits contradict each other.** Its principal-keyed H2 puts every marker write behind a root, so
  no delegate can revoke anything. That includes the handler road go offers in place of the dropped H8. **We
  recommend keystone's token form instead:** revoke a child by presenting its parent.
- **The root list is not enough.** The peer key also signs **children**, and a child of a token whose grantee is the
  peer (the `self` owner capability, any handler grant) answers only to the peer's own root. The invariant should be
  stated over every signature the peer key makes.
- **A principal-keyed guard is evaded by deferring the write**, and this peer has a live instance: ROLE's
  definition watcher re-derives under a wildcard bound after a raw `tree:put`. We adopted rust's shape for H2,
  under which no sub-dispatch writes the store, and amended it in two places.
- **Two landed-text contradictions** were logged (`SA-PY-127`, `SA-PY-128`).
- **Three defects of ours against landed §6.8 and §6.2 are confirmed and queued, not fixed.** Extensions sub-dispatch
  under a full-access grant. A sub-dispatch's presented capability is unverified and serves as the mint ceiling. And
  `revoke` unbinds the target's path.

**Still owed here, untouched by `-H`:** the core round, which is the auto-version deletion marker and then the
per-call merge rule on `pull`.

## Cut H: nothing revives, a synced revocation ends the cap, and a walk counts only what the verifier accepts (2026-11-10, identity repair set §7.14, §7.15)

**This seat's cut H is built, H-6 included**, and it is the last IDENTITY cut before the 3.14 / ROLE 2.7 fold (go `-10-i`
§0). All seventeen of go's cut H rows pass here. Before the build, ten were red.

| item | verdict here | state |
|---|---|---|
| H-6: walks count by `identity_verify_link` | ⛔ the walks asked shape, signature and liveness; §9.2 sat outside the link check; step 5 took the first chain, then checked it | built: steps 1–4a in one link check, kept once per verification; `find_authorizing` filters on it; the post-walk loop is gone |
| step 3 on a handoff | ⛔ **the anchor's revocation of a handoff never counted**: the anchor lookup answered for `identity-cert`s only | built |
| step 5's candidates | ⛔ **`identity-cert` only, so a handed-off or recovered key had no road** | built: cert, handoff, recovery. A retirement is not taken (`SA-PY-126`) |
| H-1: nothing revives | ⛔ a recovery or retirement of a handoff made C a holder again | built; the cut G pin is inverted |
| H-2: recoveries are certified roots | ⛔ certs only | built, without identity's `admissible` (it loops through `lifecycle_applies`) |
| H-3: `(revocation, *)` | ⛔ a synced revocation ended no cap | built: a sweep of the granted-cap index at every arrival fixed point and after `revoke_attestation` |
| H-4: ROLE recognizes through the verifier | ⛔ ROLE's own walk | built; `SA-PY-125` closed |

**Measured** (go's cohort gate from a frozen copy of go's tree at `157bc7f`, against py `d509664`): exit 0, **0 F in every
pass that ran** (nine of eleven): pass 1 `1865 · 1848 P · 16 W · 0 F · 1 S`, core profile `953 · 818 P · 11 W · 0 F · 124
S`, plain `1859 · 1842 P · 16 W · 0 F · 1 S`, multi-peer `295 · 293 P · 1 W · 0 F · 1 S`, role gating `7 · 7 P`. Each
single skip is §3.3's declared total-handler skip (`SA-PY-36`). In-process: 20 rows, and 13 of them are red on the cut
G build. `make test`: `6267 passed, 81 skipped`, exit 0.

**Raised, not built:** under §3.6 as written a retirement is a quorum link, so a retired key's agent certs still verify
and are recognized (`SA-PY-126`). It is not live here, and it is driven here as a mutant. Raised to arch as a possible
security hole.

⭐ **The round's lesson: a narrowing that is stricter than the text hides two things, the defect it causes and the hole
the text has.** py's step 5 took `identity-cert` only. That hid the handoff keys (H-4's defect, one layer down), and it
also hid the retirement the literal text would admit. Widening it to the text is what exposed both.

## Cut G: a handoff moves the function (2026-11-10, identity repair set §7.12, §7.10–§7.11 amended)

**This seat's cut G is built**, and it is the last IDENTITY cut before the 3.14 fold. Six of go's seven cut G rows failed
here before the build, in the same way as at go and rust before theirs. The seventh is a control that passed at every
seat, because before the cut a handoff did nothing.

| item | verdict here | state |
|---|---|---|
| G-1: one holders walk for every reader of "who holds controller under Q now" | ⛔ **every reader asked `find_attestations_by(Q)`, and a handoff's `attesting` is the old key**, so none of them ever saw one | built: `_function_holders`. Phase 2, the mint, the resolved controller and the grants reader all read it, and the binding check reads every key on a holder's road |
| the anchor's certified check | ⛔ Q's certs only, so Q's recovery naming a handed-off key found no anchor at the identity's own agents | built: follows handoffs, counts links as well as heads, asks no ended test (go's reading). Roots are still certs only, a py difference that is routed |
| G-2: a handoff's effects | ⛔ none, on any road | built: on arrival and on local create, the old key's caps are marked unless it still holds, then the new key is minted |
| §7.11 rule 2 amended | ⛔ an ending marked the target's own key only | built: every key handed off from it, under the anchor, sparing a key that still holds |
| G-3: the road bound | ⛔ bounded by the head statement only | built |
| G-4 | the agent-cap id was declared and never called | retired |

**Measured** (go's cohort gate, run against this build from a frozen copy of go's tree): exit 0, **0 F in every pass that ran** (nine of eleven): pass 1 `1865 · 1848 P · 16 W · 0 F · 1 S`, the core profile `953 · 818 P · 11 W · 0 F · 124 S` (10 more skips than cut F, which are go's ten newly profile-skipped extension rows), the plain channel `1859 · 1842 P · 16 W · 0 F · 1 S`, multi-peer `280 · 278 P · 1 W · 0 F · 1 S` with **all seven cut G rows passing**, role gating `5 · 5 P`. Each single skip is §3.3's declared total-handler skip (`SA-PY-36`). In-process: 16 rows, 13 of them red on the cut F build, and four mutants each killed by its own row.

**Routed, not built:** ROLE's recognition is a sixth reader that §7.12 rule 2 doesn't name. It finds a controller by the
certs that target its key, and a handed-off key has none (`SA-PY-125`). Also routed: our cut F premise that phase 2
enumerates a handoff was false at py too, and that is corrected.

**Seen, not built:** a revocation that arrives by sync ends no controller cap here, the same as at go.

⭐ **The round's lesson: a predicate that refuses on an ended target can't be used to list what that ending ended.**
The recovery cascade has to find every key handed off from C. identity's `admissible` refuses those handoffs once C is
recovered, so a cascade built on it found nothing. The fix is to check the signatures only, without the verdict.

## Cut F: a controller cap lives exactly as long as its controller (2026-11-10, identity repair set §7.10–§7.11)

**This seat's cut F is built**, the last IDENTITY cut, and all four of go's cut F rows pass here. Before the build, all four
failed at this seat.

| item | verdict here | state |
|---|---|---|
| §7.11 rule 1: mint only for a live controller of this peer's anchor | ⛔ **a contact's controller cert, arriving by sync, was minted this peer's `controller_grants`**: the arrival mint asked whether `attesting` was any quorum held here | built — the arrival mints exactly when `configure`'s phase 2 would, for a cert or a recovery |
| §7.10: a cap ends no later than its cert | ⛔ a cap minted as the peer's own act had no `expires_at` | built — the latest expiry among the controller's live certs bounds the cap |
| §7.11 rule 2: a recovery ends the superseded key's caps | ⛔ the compromised key's cap stayed presentable | built — every cap the old key holds is marked, through the index, then the new key is minted |
| §7.9 rule 3: a configure withdraws nothing | ⛔ this seat's configure revoked caps (`SA-PY-122`) | built — the reconcile is deleted |
| 3.13 step 4a placement | ⛔ the first binding anywhere decided | built — tier path, then the target, then `mode` |

**Measured** (go's cohort gate, run against this build from a frozen copy of go's tree): exit 0, **0 F in every pass that
ran** (nine of eleven, as at cut E): pass 1 `1865 · 1848 P · 16 W · 0 F · 1 S`, the core profile `953 · 0 F`, the plain
channel `1859 · 0 F`, multi-peer `273 · 271 P · 1 W · 0 F · 1 S`, role gating `5 · 5 P`. Each skip is §3.3's declared
total-handler skip (`SA-PY-36`).

**Routed, not built:** a handoff confers `controller`, and `configure` mints for one, but a handoff's arrival mints
nothing at this seat or at go. That is narrower than §7.11 rule 1's *"on every road"*, so it went upstream as a
question.

**Seen, not fixed (outside this cut):** `tests/integration/test_peer_max_lifetime.py::TestSigtermIsHonored::test_sigint_still_shuts_down_cleanly`
fails about one run in six when run alone, with exit `-2`. The row sends SIGINT as soon as the port opens, and the peer
can be listening before its signal handler is installed, so the default action kills it. It passed in both full runs
this round. Owed: install the handlers before the listener binds, or have the row wait on a readiness signal.

⭐ **The round's lesson: a fixture that reaches its state through a defect goes red when the defect is fixed.** One of
this seat's own rows got its controller cap from the very hole this cut closes. The fix was a history the text allows,
not a weaker assertion.

## Cut E: the peer names every controller cap it granted (2026-11-09, identity repair set §7.9)

**This seat's cut E is built**, the last IDENTITY cut, as go relayed it from arch's rulings, and every cut E row in go's
gate passes here. E-1 (§9.2 as step 4a of `identity_verify_cert`) and E-3 (ROLE `define`'s code) were already this
seat's behaviour. E-2 was owed.

| item | verdict here | state |
|---|---|---|
| E-2 rule 1: name every controller cap granted and not marked, with its link | ⛔ **nothing named them**: a slot holds the last cap per controller, and a cap bound over was reachable by no cascade | built — an index under `system/identity/granted-controller-caps/`, the same layout as go's. Each entry holds its link's chain |
| E-2 rule 2: both cascades read the index | ⛔ **a replaced record's cap escaped both**, `revoke_attestation`'s and the link cascade, and a retirement too | built — the link cascade runs to a fixed point, so a record minted under a revoked controller cap ends with it |
| E-2 rule 4: `created_at` is the mint time | ⛔ **inside one millisecond a re-mint reproduced the revoked cap** (a lockout), and two records minted one cap between them | built — a mint that would reproduce a marked cap, or one granted under another link, takes a later `created_at` |

**Measured** (go's cohort gate, run against this build from a frozen copy of go's tree): exit 0, **0 F in every pass that
ran** (nine of eleven, as at cut D): pass 1 `1865 · 1849 P · 15 W · 0 F · 1 S`, the core profile `953 · 0 F`, the plain
channel `1859 · 0 F`, multi-peer `269 · 267 P · 1 W · 0 F · 1 S`, role gating `5 · 5 P`. Each skip is §3.3's declared
total-handler skip (`SA-PY-36`).

**Found, routed, not built:** this seat's `configure` revokes the slot cap of a controller no longer live under the
anchor, which no text asks for (`SA-PY-122`). And a cap minted by the peer's own act has no link and no expiry, so a
later own-act `configure` that narrows the grants cannot narrow a controller that holds the wider cap (`SA-PY-123`).

⭐ **The round's lesson: a timestamp is not an identity.** Last round this seat told the cohort that a revoked cap
could never be minted again here, because each cap carries its mint time. That holds across milliseconds only. Rows
with the clock frozen were red, and rows on the wall clock passed by timing.

## Cut D: a chain is walked once, the trust anchor has one writer, revocation reaches the caps a record minted, and a path is absolute only by its slash (2026-11-09, identity repair set §7.6–§7.8 + `POST-0.8.3.31-A` DRAFT 3 E7 + core §1.4's ruled path rule)

**This seat's cut D is built**, as go relayed it from arch's rulings, and every cut D row in go's gate passes here.

| item | verdict here | state |
|---|---|---|
| D-1 — IDENTITY §3.6: one walk, steps 1–4 per link, a re-entry does not verify | ⛔ **the mutual pair raised `RecursionError` in 1.5 s**: cut B's memoized verify re-walked every link, and two certs authorizing each other's `attesting` re-entered the outer one. A revoked middle link was already refused | built — one walk, a per-verification verdict cache and in-progress set |
| D-2 — `create_quorum` writes no `peer_config` | **seeded `trusts_quorum`** on a fresh peer, with no check of the caller's access | built — the seed is gone |
| D-3 — ROLE's mint refusal is `403 scope_exceeds_authority` | answered `assigner_authority_insufficient` at `assign` and `define` | built |
| D-4 — revoking `peer_config`'s link revokes the caps minted from it | ⛔ **nothing did**: a cap from a caller with no `expires_at` lasted for ever after its caller's token was revoked | built — identity's first tree hook |
| D-5 — a path is absolute iff it begins with `/` | ⛔ **a permission checked at `/{local}/{X}/a` wrote at `/{X}/a`**, and the §3.5 signature-pointer builder, the inbox resolver and ROLE's path parser depended on the guess | built, with a gate against the shape |

**Measured** (go's cohort gate, run against this build from a frozen copy of go's tree): exit 0, **0 F in every pass that ran** (nine of eleven; serving-cap scope is go-only and tls13 is not built here): pass 1 `1862 · 1845 P · 16 W · 0 F · 1 S`, the core profile `951 · 0 F`, the plain channel `1856 · 0 F`, multi-peer `263 · 261 P · 1 W · 0 F · 1 S`, role gating `5 · 5 P`. Each skip is §3.3's declared total-handler skip (`SA-PY-36`).

**Found, routed, not built:** a configure that **replaces** `peer_config` leaves the caps the old record minted outside
the cascade, so a no-expiry cap outlives its caller's revoked token (driven here; proposed rule to arch). A walked chain
link is asked §9.2's confinement question here and not at go (`SA-PY-121`; we build the stricter reading).

⭐ **The round's lesson is that removing a guess finds what was written against it.** One deleted branch in
`normalize_uri` broke 159 rows, all from four sites that spelled an absolute path without its slash. The three runtime
ones would have moved every signature pointer under the local namespace. The shape is now a gate,
`tests/unit/test_no_path_is_spelled_peer_first_without_its_slash.py`, rather than a memory entry.

## Cut B: the application tier's ask of the core, the identity and continuation rulings, and three defects only the cohort gate could see (2026-11-07, `POST-0.8.3.31-A` + H-proposal DRAFT 3 + repair set §7.6)

**This seat's cut B is built at `a4db6e3`**, as go relayed it (`-07-d`, from arch `-07-a` §2/§4 and `-07-b` §2/§3), and go's
gate passes every cut B row and all four fold checks here. One red remains, which we read as a row precondition at go.

| item | track | verdict here | state |
|---|---|---|---|
| G-07d-2 — IDENTITY §3.6's chain check | T8 | **2^N, go's shape**: a 32-link chain did not finish in 300 s | built — one verdict per link per verification |
| B-7 — §7.6, the stored `configure` record | T8 | **the arrival mint ignored a revoked caller**, and `create_quorum` seeded unbounded grants | built, and the caller's chain is kept (the gate's control arm found that it was not) |
| B-8 — E-14, one hold across the bind | T8 | **a removal released nothing** | built |
| B-9 — §3.6a one handler/path/op, §3.6 step 4 | T8 | the shape held; **a wildcard passed, and a cross-peer dispatch carried no `deliver_to`** | built — the servicing peer delivers |
| B-10 — §3.6b advance authority | T8 | the target's check read the trigger's capability | built |
| B-3 — H-1, H-2 | T10 | no collector here; **H-2 was not conformant** (a `name` fallback, D1's code, no V7) | built |
| B-4 — H-5 | T10 | **a foreign prefix never fired**; root keyed as written; no slash refusal | built |
| B-4′ — H-6 (`SA-PY-120`) | T10 | validator and builder in two frames under `/`; **a handler-set config armed with no excludes** (the gate hung) | built |
| B-5 — typed decode | T10 | merge masked a forwarded error as `404`; chunks unchecked | built |
| B-6 — A-57 | T10 | not present: no reconcile path exists | — |

**Measured** (go's oracle, frozen at `27a9313`): pass 1 `1861 · 1844 P · 15 W · 1 F · 1 S`, 1b exit 0, 2/3/4 `0 F`,
6 `1855 · 1 F · 1 S`, **7 exit 0**, 7b exit 0; 5 and 8 not run. The F is
`authz_mint_foreign_granter_subset_identity_configure`, which snapshots `peer_config` before its own `create_quorum`.

**Found, not fixed, named:** `EntityTree.normalize_uri` reads a peer-id-shaped first segment as absolute, and §5.4
does not (176 call sites, unmeasured) — *ruled a security defect and fixed in cut D, above*; py-to-py result delivery back over a socket is unmeasured; DISCOVERY's
`grace_window` reap is dead code.

⭐ **The round's lesson is the cohort gate's control arms.** Two of the three defects it found were features our own
rows passed for the wrong reason: one fixture wrote config in the opposite order from the handler, and one put the
caller's token in the store itself. The second is the K-38 shape again, so it is now a ratified discipline
(`docs/agents/memory/TESTING-FIXTURES-AND-MUTATION.md`).

Packet: `ROUTING-2026-11-07-b-entity-core-go-entity-system-architecture-cut-b-is-built-at-py-the-chain-check-was-2-to-the-n-here-a-foreign-prefix-never-fired-and-h-2-was-not-conformant`.

## T8 "cut A": a mint is judged in its grant's frame, `keep` answers only what the caller could read, and a continuation's stored authority is verified (2026-11-07, `0.8.3.31` + `POST-0.8.3.31-A` DRAFT 2)

**The core is folded (`0.8.3.31` and eighteen extensions) and this seat has built its whole cut A**: arch's audit item
I-2, the sweep to the folded text, go's six extension classes, the four items of `POST-0.8.3.31-A` DRAFT 2, and rows
7–8 — routed by go as one release (`-06-b`, `-06-d`, `-07-a`). **Cut B followed once go's three-seat gate closed cut A**
(above).

| what | verdict here | state |
|---|---|---|
| X-12 — a mint's two frames | **both wrong readings were here** (`request`/RL2 local-both; `configure`/`register` caller-both) | built, one kernel helper, and a gate |
| I-2 — IDENTITY `configure` | **no comparison at all** | built (rule 1; rules 2/3 → `SA-PY-119`) |
| X-2 — remote `keep` | oracle open; DRAFT 2's *whose bound* trap was this seat's shape | built to DRAFT 2 |
| X-10′ — the attestation walk | **33 accepted, path-local** | built — 32/33, clamp, min-depth map |
| T-1b — case 3, E9 | not present | pinned |
| class 3 — continuation's stored cap | **never verified**; a self-authored `/*/*` root installed and reached every handler | built |
| class 4 — result `deliver_to` | **not built** | built |
| classes 2, 5 | not present | — |
| row 7 — a carried `content_hash` | **trusted at `content:ingest`, and at `substitute`** | built, plus a store guard |
| row 8 — REVISION required excludes | **wrong frame, both spellings** | built |
| row 9 — manifest vs dispatch | separate lists | answered, nothing to build in this cut |

**Named as not built at cut A, all three built in cut B (above):** CONTINUATION §3.6b; one v1.30 ending (a plain removal
of a continuation's binding did not release its retained chain; E-14 ruled it one hold across the bind); `SA-PY-120`.

⭐ **The round's lesson is the gate it produced.** Six mint sites each called a correct primitive and omitted two
arguments that defaulted to the local frame. `tests/unit/test_every_handler_subset_check_names_its_frames.py` now fails
any handler-tier subset check that names no frame, with a two-entry ledger of the sites where local-both is the rule.

⭐ **Four of the fixes (classes 3 and 4, rows 7 and 8) were built by parallel agents in isolated worktrees**, after a
read-only audit agent located all of them; each drove its defect red before fixing it, and their commits were reviewed
and taken onto `dev` unchanged. The class-3 agent's
first act was to show the escalation live, which is why §4 of the packet can say *installed `200` and the `tree:put`
landed* rather than *reachable by reading*.

Packet: `ROUTING-2026-11-07-a-entity-core-go-entity-system-architecture-t8-is-built-at-py-both-mint-frame-readings-were-here-and-the-continuation-cap-was-never-verified`.

## A write is judged once at a fixed point, `put` is an arrival, and §9.2 confines only what is not the handle (2026-11-05, DRAFT 18 + the identity repair set's §7)

**Arch has ruled every open question of this arc** (companion DRAFT 18; the repair set's new
§7, reopened after two months on hold). The fold now waits on builds, not on readings. go
routed this seat three in-round items and three that do not gate the fold, and **all six are
in**:

| id | what | state |
|---|---|---|
| **P-G-05f-1** | one merge is judged after its last binding | **built**, both bind orders |
| **P-G-05f-2** | a recovery created with its K-of-N signature carried → `200` | **built** (`SA-PY-117`) |
| **P-G-05h-1** | two statements reading one contacts entry, in both orders | **built** — the fixed point |
| **P-G-05h-2** | §9.2 as scoped, and R-5 (a remote `put` is an arrival) | **built**, two rows inverted |
| **P-G-05h-3** | confirm R-1's keeper is met here | **confirmed**, `identity_entitled_signers` |
| — | R-6, a revocation ahead of its chain stays bound | already conformant, now pinned |

### The round's finding: the convergence was a single pass, and the order decided the verdict

Last round built the arrival convergence this seat had never had. **It judged one pass in bind
order**, which is item 42's rule for what is *kept* and not for what is *judged*. A merge
carrying a `quorum-publish` and a correct recovery of its handle refused the recovery when the
recovery bound first — and accepted it when the publish did. Same two statements, opposite
verdicts, chosen by a dict order.

⭐⭐ **And the obvious fix — re-judge what was refused — is still wrong, which arch found by
reading go's code rather than running it.** Accepting a statement can change what another
statement's verdict reads, because item 54 **moves a contacts entry**. So the convergence is
now a **fixed point**: every candidate re-judged, accepted ones included, until a whole pass
of verdicts repeats; side effects once, on first acceptance, all in one function; the unbind
at the fixed point and never during it. The two-statements row is red against a single pass
**and** against a re-judge-the-refused loop.

### §9.2 was in the one place it could not fire, and its set included the handle

Read literally, §9.2 refuses the three-key default's own voice — there the controller **is**
the public handle. `GUIDE-IDENTITY` §8.3 said so, and the repair set filed the contradiction on
2026-09-09; nobody re-read it for two months. **At this seat the check was also misplaced and
used the wrong evidence**: a pre-bind scan in `create_attestation` over *already-bound*
signatures, so it was a no-op on a fresh create and never ran for an arrival at all. It is now
a clause of `identity_verify_cert` over the statement's **entitled signers**, with the set
scoped to keys attested by a non-handle-bearing controller cert that verifies to the reader's
own anchor — ended controllers included. Two rows in `test_identity_v32.py` asserted the
withdrawn reading and are inverted in place.

### A `cc:` packet about two other seats carried a live defect of ours

⭐⭐ **`entity-core-rust` compared itself to go, we were only `cc:`, and the shape rust rejected
was the shape we had just built.** rust's §2: cap side effects run at the fixed point, not on
first acceptance, because *"in go's shape, a cert accepted in pass 1 and refused in pass 2 has
already minted its cap, in one bind order and not the other."* rust said it had not measured
whether anyone has it.

**We did.** `TestACapEffectWaitsForTheFixedPoint` is red against first-acceptance: a reader
revokes its own peer→controller cap for a retirement it then refuses, in one bind order and not
the other — and **nothing un-revokes a cap**. Phase 2b now dispatches on a closed effect class
(`READS` / `CAPS` / `ALL`): what a verdict reads runs during the iteration, local capability
effects run once at the fixed point for statements still accepted.

⚠ **Every other entry in `ROUTED-CLAIMS-ABOUT-US.md` is *a packet's claim about US is
hearsay*. This is the inverse**, and it is now a law there: a `cc:` means *not on the hook*, not
*not about you*. Read a `cc:` packet's differences-from-another-seat section against your own
build.

### Open, and not ours to close

- **`SA-PY-116`** — whether §9.2 applies to a **revocation** at all. The two rules point
  opposite ways and refusing a revocation is fail-**open**. go built the exemption and asked
  arch; we build it identically so the cohort does not split, and the entry is what stops that
  reading as settled. Its second half — ENCRYPTION letting a sub-controller sign a public
  encryption cert, which §9.2 forbids — we have not built either way.
- **`SA-PY-117`** — filed as our own defect, not a question: item 55 binds `old_handle`'s
  **value** and §4.3 makes the field OPTIONAL for a non-handle-bearing target. A MUST on a
  value is not a MUST on presence.
- **`SA-PY-118`** — **a real cohort split, and we are the other side of it.** Does an arrival's
  keeper run on a `put`? rust built *no* (core C §2 item 3), we built *yes* (R-5 + items
  22/34). Both are measurable from outside, so one of us has a row that will invert. ⚠ go's own
  R-5 row decides it **by accident** the moment it puts a K-of-N cert whose signatures are only
  carried, which is why the packet asks go to write that arm deliberately.

### Measured — and go's own gate is the measurement that counts

⭐⭐ **`validate-complete.sh python`, from a frozen copy of go's clean tree at `6325476`: nine
of eleven passes ran and every one exited 0, and ALL SIXTEEN `identity_d16_*`/`identity_d17_*`
rows PASS** — including the four that were red at `39b8b46`
(`one_merge_is_judged_after_its_last_binding`,
`a_recovery_created_with_its_signature_carried_is_200`,
`two_statements_reading_one_entry_in_both_orders`,
`9_2_confines_the_controllers_that_are_not_the_handle`). **The fold's py dependency is zero.**

Pass 1 `1843 · 1826 P · 16 W · 0 F · 1 S`; pass 7 `251 · 249 P · 1 W · 0 F · 1 S`; passes 2/3/4
and 7b all P. Passes 5 and 8 **NOT RUN** (go-only flag; no tls13 binding), so this is quoted as
*nine of eleven ran and exited 0*, never *all eleven*. No tree-moved warning; every pass's
peer-manager line reads *"already built from `a83eacd776c4`"* — one build, one commit. Ports
14471/14421. ⚠ **Launched only after another seat's `validate-complete.sh rust` had exited** —
a concurrent gate reddens a category in one burst that reads exactly like a peer defect, and
this seat has ten instances of that class.

The warns are pre-existing and match go's own column for us. ⭐ **The one scored skip is the
spec-mandated one and nothing is owed on it** — `connectivity.handler_not_found_on_unregistered_path`
is `SA-PY-36`, **ruled in our shape 2026-09-04**: `0.8.2.8` added §3.3's total-handler
exception, so at a peer registering a catch-all pattern *"no unregistered path exists, the
row's input is unconstructible, such a peer is conformant, and the check MUST record a declared
SKIP."* go's `classifyHandlerNotFound` tags it `totalHandlerSkipMarker` and `isTotalHandlerSkip`
exempts it, which is why the pass exits 0. ⚠ **This was first written up here as *"a skip counts
as a failure, and that row is owed work"*, which was wrong** — the rule's own exception is the
one category of skip that is not a failure, and the filing that produced the exception was
ours. *Re-read your own ruled filings before calling a skip a debt.*

`make test` — **`6015 passed, 81 skipped in 144.11s`, exit 0**. Local
`uv run pytest tests/ --ignore=tests/interop` — **`6034 passed`**. Ruff delta **0** (738
before and after). Each fix mutation-checked: a single-pass loop reddens the two-statements
row, removing `put`'s convergence reddens R-5, removing §9.2's clause reddens three rows, and
running cap effects on first acceptance reddens the cap row.

⚠ **One gate went red on a refactor it should not have cared about**, and the fix was in the
gate: `test_the_merge_keeper_runs_with_no_suspension_point_before_it` was keyed to a call site
that moved one level down into the body `put` now shares. It now asserts the property —
caller's statement order, plus *the callee is a plain `def` with no `await` in it* — which
covers both callers and is stronger than what it replaced.

## Phase 2a had one caller, item 59 took it away, and the orphan was a takeover hole: this seat had no convergence point for an arriving statement at all (2026-11-05, DRAFT 17 · C 11 · D 4)

**DRAFT 17 adds no item.** It rules five readings and adds one thing that is not a rule: a
**satisfaction mode.** Items 49, 50, 54 and 58 are satisfied *"only where the publish reaches
the reader by sync from the identity's peer, and the event arrives the same way … an in-process
row is the implementation's own reading of the item, so it cannot show that reading is wrong."*

**That rule found a hole here the day it was written, and it is the hole it was written for.**
Six of this seat's own rows were named after those items and every one of them passed, because
every one of them drove the operation a caller invokes — the one source of §6.3's four that
was built.

### The ask was two lines of deletion; the finding was underneath it

`P-G-05a-1`: make an invoked `process_attestation` answer `400 attestation_not_verified` and
**leave the binding** (item 59, our own `SA-PY-112`, ruled option 1), and invert the one row
that asserted the unbind. Both done, mutation-checked, four rows red against the unbind
restored.

⛔ **Then `_fail_closed_unbind` had no caller.** §6.3 phase 2a's fail-closed unbind is written
for *"a binding that a sync or other non-local path produces"*, and at this seat
`identity_verify_cert` had **exactly two call sites** — the local create and the invoked
operation. There was no third. **An identity-context attestation arriving by
`system/tree:merge` bound and was never judged**: not verified, not unbound, no publish
seeding, no handle move.

**go's gate measured it from outside, within the hour.** go had already built the four contact
rows (`G-C-38`), and all five were red at this seat on the first run:

- **four** with *"the identity's publish, signed by its quorum and its handle, did not seed
  the reader's entry for the handle (entry `0000…`): every other verdict in this row reads
  that entry"* — the fixture step did nothing, silently, so every verdict after it was read
  off an empty entry;
- **one as a fail-OPEN**: *"Q′'s recovery of h, a handle Q′ certified without h's signature,
  was applied at a contact with no entry for h."* A party taking a handle it does not own,
  which is exactly what arch narrowed the two-peer rule to four items to prevent folding
  unseen.

### What is built

**`converge_arriving_attestations`** (`identity.py`), called from `_handle_merge` **after** the
merge's keeper, over the whole bind set: phase 1 on each arriving statement, phase 2a's unbind
on failure, phase 2b's side effects on success. **One body with the invoked operation**
(`_converge(..., arrival=…)`), so phase 2a's scope is an argument rather than two
implementations that drift apart.

Three details each cost a defect to get right:

- **After the keeper.** The keeper is what puts a carried signature at the §3.5 pointer the
  verifier reads. Converging inside the bind loop refuses every correctly signed arrival **and
  then unbinds it** — a fix that would have been strictly worse than the hole.
- **The quorum event subtree is in the filter.** A filter written from the handler's own name
  covers `system/identity/**/cert/` and silently drops the publishes, which arrive at
  `system/quorum/{hex(q)}/event/{hex(h)}`. That is four of the five red rows.
- **The frame is IDENTITY's own, not the merge caller's.** A convergence running under
  `system/tree`'s grant authors identity's side effects — a seeded anchor, a moved handle, a
  minted cap — on the authority of whoever sent the merge.

### The keeper shapes go asked us to check, and two were live

go's `-11-05-d` §3 read our source and said *"py may have all three."* Measured: **two of three
were live, and the third was live in a narrower shape than go described.**

- **A handoff kept only k0's signature.** `entitled_signers_for` answers `[attesting]` when
  `attesting` is not a quorum, and a handoff's `attesting` is a key — but
  `identity_topology_for` requires **both** keys. So the entry never followed its handle
  (item 54).
- **A recovery kept only the current set.** §9.4 also judges it against the **cached
  publish's** set (item 49), so a recovery after an update was refused at every contact.
- **A recovery of a handoff had no path.** §5.3 gives a lifecycle event its target's tier and
  reads `properties.mode`; a rotation has none. Filed as `SA-PY-115`, a concurrence with go's
  own reading to arch.

⚠ **All three are SILENCES, and that is the lesson rather than the fix.** A dropped entitled
signature ends with the request; the reader that needs it looks at read time and finds
nothing, which is indistinguishable from a statement nobody signed. go named why no local row
could see them: *"those rows wrote signatures straight into the store and so never exercised
the keeper."* **Every fixture of ours did exactly that.**

### The gate that found the orphan found a second one

`tests/unit/test_identity_dispatch_table_is_wired.py` gained
`TestNoPrivateHelperOutlivesItsLastCaller`: every module-private function in `identity.py` has
a caller somewhere in `packages/` or `tests/`, or a ledger entry. **Its first run found
`_extract_attestation`** — left behind by the PREVIOUS round's item-59 build, which had
survived a full suite, a `make test` and a cohort gate run.

⭐ **The existing ledger catches a name that was never wired; this catches a name that STOPS
being wired**, which is the harder direction: nothing in a diff says *"this function now has
no callers"*, and the orphan carries a docstring quoting a MUST.

### Filed, and the rulings received

**All six of our DRAFT 16 filings came back ruled** (arch `-11-05-a` §2): `SA-PY-108`, `109`,
`110` and `111`-case-3 **as built**; `SA-PY-112` **our way and this round's build**;
`SA-PY-111` cases 1–2 **on a premise that does not hold** (§7.2 puts a contact's agent certs
under the identifier, one hop from where our trace looked); `SA-PY-113` to IDENTITY's next
revision. **`SA-PY-109` moved the text** — item 57 gained a bullet for it — and it is the one
filing where we had deliberately not done what an item said, argued from what the check
protects rather than from the wording. **go withdrew its revoker pointer**: our second
inference branch is `EXTENSION-ATTESTATION` §4.3's self-revocation, which item 56 leaves
alone.

New: **`SA-PY-114`** (this round's build) and **`SA-PY-115`** (§5.3's silence, a concurrence).

### Measured

- **`make test`** (the canonical gate): **`5998 passed, 81 skipped in 145.93s`, exit 0**, run
  twice at this tree for the same count, with all fourteen DRAFT 17 rows collected in-container.
- A local `uv run pytest tests/ --ignore=tests/interop`: **`6016 passed`**. Both are expected to
  differ; the container is the gate.
- **ruff 738, delta 0.**
- **The cohort gate**, third run, against a **frozen copy** of go's working tree at `d4767ab`:
  **nine of eleven passes ran and every one exited 0**, pass 7 `244 · 242 P · 1 W · 0 F · 1 S`,
  and **all five DRAFT 17 two-peer rows pass**. Per-pass numbers in the round's packet.

⚠ **Two of the three cohort runs this session are not measurements, and the first one is where
this round's work came from.** The script said so about run 1:
*"The Go tree changed while this gate ran (tree `1a4daa43…` at start, `ccbca657…` at end) …
this run is not a measurement of either tree."* go's seat was committing the contact fixture
while the run was in flight. **The re-measurement runs against a frozen copy of go's working
tree**, taken with `tar` rather than with git, because this repo does not run git in a sibling
tree. That is the detection this seat's own *"a gate run across a moving tree produces numbers
that read as one measurement"* finding asked for, arriving from the script rather than from us.
**Run 2 died on the host**: btrfs metadata at 97.8% of 23 GiB with the device fully allocated,
so every write failed `ENOSPC` with 73 GiB of data space free — it broke podman, failed
`make build` inside the gate, and its pass-7 timeouts were host casualties. Recovered with
`podman image prune` (metadata → 46.3%). **Run 3 is the number.**

## A lifecycle event answered to nobody, a chain's root was an authority three times over, and a rule we told the cohort was built sat one line under an early return (2026-11-04, DRAFT 15 + 16 · C 11 · D 4)

**The signature companion's DRAFT 15 and DRAFT 16 are built in one round — items 49 through
60 — which closes the companion's scope.** Arch's own §0 says so: a finding that one of items
1–60 is wrong *as written* reopens it, and anything else goes to IDENTITY's or QUORUM's own
revision. This is the last round where a companion item number is something this seat is
catching up to.

**Eleven items. Five were live security defects here, one was a requirement with a constant
named after it and no caller, and one was a rule this seat had told arch it already had.**

### The hole that reached the identity's own agents (item 55)

⛔⛔ **`identity_topology_for` judged a recovery or a retirement K-of-N over its own
`attesting` quorum, and nothing tied `target_cert` to that quorum.** §3.6 step 5 skips the
chain walk when the attesting party is a quorum, so there was no check anywhere: quorum Q′
signs a retirement naming the victim's controller cert, it verifies over **Q′'s own** set,
inherits the target's function under §4.3, and the side effect **revokes this peer's local
peer→controller capability for the victim's key.**

**go measured that at this seat from outside**, with
`identity_d15_a_retirement_by_another_quorum_revokes_no_cap`, and asked us to find the door
before building anything else (`P-G-04c-2`). It was the **create path**:
`_handle_attestation_write` applied cap side effects unconditionally, under a comment that
said doing so pre-validation was *"safe … because consumers will trigger the corresponding
revocations."*

⭐ **That sentence is the finding.** It is sound for **issuing** a capability — a later
refusal withdraws it — and false for **revoking** one, because nothing un-revokes. The
asymmetry meant a foreign quorum's retirement needed no verification, no anchor, and not even
the right request shape: py answered `400 invalid_request` to go's `process_attestation` call
**and the capability was already gone.** The operation that was never meant to be the
authority did the damage; the one that *is* the authority answered an error.

### A chain's root is not an authority, and it took three rounds to stop being one

The round's shape is one mistake found three times, by three different readers, in three
places:

| where | found by | what |
|---|---|---|
| a recovery or retirement (item 55) | arch's **second** adversarial review of its own draft rulings — which broke the **first** review's fix | *"the quorum at the root of the target's chain"* was arch's own first answer, and a quorum can certify any key, so Q′ ends a chain at Q′ wherever a link is a key |
| a revocation (item 56) | `entity-core-keystone`'s **cold read** — the fourth reader of the final wording and the first who did not help write it | `identity_is_authorized_revoker` still walked the chain. Grind a content hash below the genuine cert and ATTESTATION §5.1's existential walk ends every agent cert at the attacker |
| a recovered key (item 57) | the same cold read | a recovery carries `target_cert`, not `supersedes`, so the recovered cert stayed **live** and the lowest-hash tie-break answered the compromised key |

⭐⭐ **The cold read is the control this cohort did not have, and it worked exactly as
designed.** Two reviews of the same text by people who had written it found items 54 and 55;
a reader who had not found three more in one pass. Items 56, 57 and 60 are all **pre-existing
holes in the landed text**, and two of the three were live here.

### The one we reported as built and had not built (item 49)

⛔⛔ **Found while wiring item 55, in our own code, one line from where we were working.**
§9.4's cached-anchor check for a recovery sat in front of an early `return True`, so it
**replaced** the current-set K-of-N instead of being added to it. Item 49 is explicit — *"§9.4
is added to phase 1. It does not replace it"* — and **arch's ruling table records "py concurs
as built."** We did concur. We were wrong about our own control flow.

What it cost is exactly what item 49 describes: a contact that holds a `quorum-update`
retiring set S and still caches a publish naming S accepted **S's** recovery of the handle.
Item 41's retired-set attack, moved to §9.4, live here — and there was a row asserting the
behaviour that is now withdrawn.

⚠ **The lesson is not *check your work*.** Last round this file recorded *"a requirement split
across two functions gets built in the one the row names."* This is the next shape along: **a
seat's own answer to *"do you have this?"* is produced by reading the intent, and the intent
was right.** The discriminator was five lines of control flow, and nothing but opening the
function would have found it. *When a cohort asks whether a rule is built, the honest answer
cites the branch, not the design.*

### A constant named after a side effect nobody applied (item 54)

**`HANDLER_ID_UPDATE_HANDLE_CACHE_TO` existed, was named in the §6.3 dispatch table, and
nothing called it.** So after a verified handoff or an applied recovery the contacts entry
stayed keyed to the **old** handle, and every later lifecycle event for the new handle found
no anchor and was refused fail-closed — a silent denial, which is the failure mode this
companion keeps turning up.

That is the same class as go's §3 from the DRAFT 14 round (*"there was none — a TODO"*) and as
this seat's own half-built §9.4, and it now has a third shape worth naming: **a requirement
can read as built because something is named after it.**

### What else moved

- **Item 54 withdraws item 46, which this seat shipped one round ago.** A publish seeds an
  empty entry only where **h itself signed** it — the cert condition proved Q's claim about h
  and nothing about h. It was also **too strong**: a four-key identity's identifier cert is
  internal, so no contact holds it and a four-key identity could never seed at all.
- **Item 52** puts phase 1 on every local create and gives every verification failure one
  code, `400 attestation_not_verified` — **reversing** last round's sweep onto `403
  capability_denied`, which we filed as `SA-PY-106` while complying. Arch ruled the filing's
  way, same day.
- **Item 59** makes `process_attestation`'s request its stored path. All three seats had
  invented a different shape; ours cost go's gate the ability to measure item 55 at all.
- **Items 50, 51, 53, 58, 60** — a revoked publish is no head and a dead anchor is kept; a
  move checks the path it leaves and reads it from where the entity *is bound*, not from a
  `properties.mode` a move never rewrites; `404 quorum_not_found` becomes IDENTITY's own code
  and retires our `BORROWED` ledger entry; the reader's own quorum outranks a contacts entry
  for a handle it certified; *handle-bearing* is function **and** path.

### Measured

**`make test`: `5978 passed, 81 skipped in 145.28s`, exit 0** — the canonical containerized
gate at this cut. A local `uv run pytest tests/ --ignore=tests/interop` reports `5997 passed`,
and both are right for the reasons `AGENTS.md` gives.

⭐⭐ **And the cohort gate is `REAL_EXIT=0`** — `./scripts/validate-complete.sh python` from
go's tree at `e0d4a23`, py at `868ce56`, ten of twelve passes run and every one exits 0; pass 7
(multi-peer) is `238 · 236 P · 1 W · 0 F · 1 S`. **All six of go's DRAFT 15/16 rows pass**,
including the five that were red against this seat at `0a9e0d1`.

⚠ **That is the THIRD run, and the first two are part of the result.** Run 1 was not a valid
measurement at all and is reported as such rather than quoted: the tree moved under it, and
peer-manager builds the image from the working tree, so its twelve passes measured three
commits and a dirty tree while the summary read like one run. Run 2, clean at one commit, had
two rows left. Run 3 is the number. **Each failed for a different cause** — go's own rule, now
holding for the third round.

⛔⛔ **The cohort gate found a conformance defect no local instrument could, and the reason is
structural.** `revoke_attestation` authored a revocation carrying `properties.target_cert`;
`EXTENSION-ATTESTATION` §4.4 gives the entity as a literal and it has no such field, because a
revocation's target is `attested`. The extra property changed the **content hash**, so every
signature a conforming caller computes was over a hash this peer never authored — and **every
local fixture built its revocation with the same helper the handler used**, so fixture and
implementation agreed and the suite was green. *A fixture that constructs its expectation the
way the implementation constructs its answer cannot disagree with it.*

**One field, eight red rows**, each reading as a different defect: two `revoke_attestation`
calls at `400`, the five `quorum_revocation_counts_*` rows **downstream** of them (configure,
the controller walk, the resolved signer set, ROLE recognition — all correctly reporting a live
certificate because the revocation was never bound), and
`encryption.cert_lifecycle_tier_c`.

**48 new rows across three new files** — 25 for DRAFT 15, 19 for DRAFT 16, 4 for the
dispatch-table gate — plus the DRAFT 14 and v3.2 rows this round had to invert. **Every new
rule was confirmed red against a planted defect of the rule it names**: twenty-three plants,
one at a time, each required to redden its own row and nothing else, including both fixture
traps the cohort relays (Q′'s cert must sort **first**; a recovery must sort **above** its
target). Three plants found rows that were green for the wrong reason and are recorded in the
rows themselves:

- a carried cert that *"would verify"* did not, so a params-preference defect survived;
- a DRAFT 14 arm refused a hostile publish via item 41's **fork** rule rather than item 54's
  signature, because two unlinked first publishes are two heads;
- item 51's same-mode no-op has **no observable difference at this seat** — phase 3 already
  guarded the destructive unbind and `emit` suppresses a same-hash event — so the row says so
  rather than pretending to drive it.

### Filed, not settled

**`SA-PY-108` … `SA-PY-112`**, all routed this round. Three are compositions of two ruled
items that nobody has read together: `process_attestation`-as-an-operation is a **third** case
for §6.3 phase 2a and item 52 ruled two (so a caller can delete a legitimately bound
attestation by asking during a sync window); item 55's one-hop entry plus item 60 means **no
agent-cert removal reaches a contact in the four-key shape**; and item 54's signature-as-
evidence lost item 46's *either order* property, so a signature arriving after its publish has
no trigger. `SA-PY-109` is the one place this round we did **not** do what an item says — item
57's literal reading would *permit* a retired controller's signature under `public/`, because
§9.2's confinement set has the opposite polarity to every other reader of *live*.

## Any quorum could seed any handle's trust anchor, IDENTITY checked no caller against the paths it derives, and the half that was built had a row telling the truth about it (2026-11-04, DRAFT 14 · C 11 · D 4)

**The signature companion's DRAFT 14 is built — items 41 and 44 through 48 — with core C
DRAFT 11 and D DRAFT 4.** Arch's worklist for this seat (its §5b, relayed by go as
`P-G-03g-1`) had five *build* or *check* columns. **Four were live defects or requirements
never built here, two of them security holes**, and the fifth — item 48, which arch asked us
to check *first* — holds, but for a reason narrower than we would have claimed.

### The security hole: a cached anchor belonged to whoever claimed it (item 46)

⛔⛔ **`_seed_quorum_publish_cache` keyed its entry by the arriving publish's own
`published_handle` and checked nothing else.** No test that the publishing quorum was the
handle's, no set-once, no chain rule. So Mallory's quorum Qm publishes with
`published_handle` = Alice's handle; a contact that had not yet cached Alice seeds **Qm's**
snapshot at `contacts/{hex(Alice)}/quorum-publish`; and §9.4 then validates Qm's
compromise-recovery rotation of Alice's handle against it. **The anchor that exists to stop a
takeover performed one.**

⭐ **Arch found this by reviewing item 41's own DRAFT 14 rule. No implementation reported it,
and arch said so plainly: *"We have not read any seat's `seed_contacts_cache` for this. Check
yours. If it seeds by handle alone, it is open today, independent of this round."*** It did,
and it was.

⛔⛔ **The part that is ours to learn is the SHAPE, not the hole: our §9.4 half WAS built, was
fail-closed, and was pinned by a row that told the truth.** Last round's tracker entry reads
*"**already conformant** — `_verify_recovery_against_cached_publish` reads the snapshot as
written and passes no resolver. … **Pinned by a row so *already right* is a claim**."* All of
that was accurate. Twenty lines away in the same file, the function that *populates* the thing
§9.4 reads had no check at all, and no row looked at it.

**Compare go, which reported the inverse at its own seat** (its `-11-03-h` §3): there
`seed_contacts_cache` did not exist — a TODO — and §9.4's check was not built either, while
**two comments claimed it ran "via §9.4 fail-closed."** go's conclusion is the one to carry:
*"a comment, a handoff or a spec-conformance table can say a MUST runs when nothing implements
it."*

⚠ **And ours is the harder version of go's.** An absent function with lying comments is
findable by opening the function. A requirement **split across two functions**, where the
consuming half is built and rowed and the producing half is not, reads green on every
instrument there is — the row passes, the claim in the tracker is true, and the sentence *"item
46 is conformant here"* would have been written by anyone checking the way we checked. ⭐ **The
rule this earns: when a requirement names a condition over two entities or two functions,
enumerate both sides before claiming either.** The entry went to
`AUTHORIZATION-AND-CAPABILITIES.md`; what makes it a check rather than prose is the row that
now drives the **seeding** side with a hostile quorum that **shares the victim's signer key**,
so K-of-N cannot refuse it first and only the `whose` comparison can.

### The takeover DRAFT 13 was open to, closed by declining go's own recommendation (item 41)

⛔ **DRAFT 13 judged a superseding publish over its predecessor's snapshot whether or not the
predecessor verified.** So a retired set whose keys leaked forges a first publish naming
itself, then a successor of it naming any set at all: a reader new to the quorum **rejects the
parent** (it is not the current set) and **accepts the child**, because the forged parent's
snapshot signed it. Live here, live everywhere, reported by nobody.

A publish now verifies only if it is **anchored** (its signers as a set and its threshold equal
`current_signer_set` at the reader's `as_of`, **and K of that set sign it**) or **continuing**
(it supersedes a publish that itself verifies and the quorum has not revoked, and K of that
predecessor's snapshot as written signs it). **Two heads are a fork and determine nothing** —
fired on two *heads*, not on two differing sets, so heads naming the same set do not read as
agreement.

⭐ **The process note worth more than the item: go recommended the rule that would have kept
this hole open, and arch declined it using go's own argument against go's own first lean.**
*"A set the chain has replaced can sign a statement claiming any moment and any chain position,
and nothing a reader holds contradicts it."* A seat that writes down the argument against its
own preference hands the next reader the tool to overrule it.

⚠ **One DRAFT 13 row of ours asserted the rule DRAFT 14 withdraws**, and it is amended in
place with the old assertion kept, inverted, as the control — because that input is the one
whose answer moved, and a round that deletes it loses the only row that can tell the two drafts
apart.

### IDENTITY had zero caller-path checks, and a composed write is checked in its owner's frame (item 45)

⛔ **`check_caller_permission` appeared nowhere in `identity.py`.** Every path the handler
derives — an attestation's §5.3 tier path, a revocation's canonical path,
`publish_attestation`'s new path — contains the hash of an entity the handler itself authors,
so no caller can name it and **dispatch never saw it**. Core §6.8 row 1 has been landed for
rounds: *"derivation is not the discriminator."* A fail-open against a rule nobody had applied
here.

⚠ **go shipped the wrong *frame*; we shipped no *check*.** go's `create_quorum` checked the
composed quorum path as `system/identity` `create_quorum`, which arch corrected: the frame is
the **namespace owner's**, so it is `system/quorum` `create`. *"IDENTITY's surface is a route
to QUORUM's authority, not a second grant of it. Otherwise a grant on an IDENTITY operation
would create quorums that QUORUM's own grants do not reach."* Having no check at all meant
there was no wrong frame to correct — which is not the better position.

⚠ **And `system/identity` had no serve bound, on a reason that was the condition rather than an
exemption.** Its declaration read *"its attestation and revocation cascade write the tree
directly, **under the caller's authority**; it makes no sub-dispatch"* — and *under the
caller's authority* is precisely what row 1 governs. With no bound the row-1 ceiling is the
empty own grant, which admits nothing, so adding the checks without the declaration would have
refused every `create_attestation`. That is the trap rust hit on item 44 and go hit on item 45,
reached here from the third direction.

### Item 44: the comparison refused what our own fixtures were sending

**`:update`/`:publish`'s single effective target is `system/quorum/{hex(params.quorum_id)}`,
and anything else is `400 invalid_request`.** All three seats required a target and compared
none, so a handler could act on Q while dispatch authorized Q′.

⛔ **Two test helpers here existed only to defeat that.** `_expected_update_path` and
`_expected_publish_path` reproduced the handler's `make_attestation` call byte for byte so a
row could pre-compute the **event** path, under a docstring that said so: *"mirror the
handler's canonicalization to pre-compute the path callers must pass as resource_targets."*
Item 44's rule is that **no caller can be asked to do that**. ⭐ **A helper whose only purpose
is to let a test do what no real caller can do is the tell**, and it stood for rounds because
it worked. Both deleted; five call sites now pass the path a caller already holds. go's gate
row had the same defect and go's own comparison caught it.

### Item 47: sixteen spellings, and the one gap another seat measured

**QUORUM gains `404 quorum_not_found` and `400 quorum_resolver_unavailable`; IDENTITY gains a
table that adds no code, and everything outside it falls back to its status's default.**
Sixteen spellings left `identity.py`.

**`:verify` now answers an unavailable resolver as a read** — `200 {valid: false, signed_by:
[], reason: "quorum_resolver_unavailable"}` — where it refused `400`. That was go's one
item-47 finding against this seat, and it is the second instance of a shape item 38 set for
`quorum_chain_forked`: *two operations, two answers, one condition.* Two instances make it the
operation's rule rather than a carve-out.

⚠ **Two of the resulting codes say the wrong thing and are routed rather than swallowed.**
`SA-PY-106`: a K-of-N signature failure now lands on `capability_denied`, telling a caller to
look at its capability when nothing was denied to it — core forbids the *mirror* of this and is
silent on this direction. `SA-PY-107`: an absent `trusts_quorum` falls to `handler_not_found`,
whose core definition is *no handler is registered at the resolved path*, which is false of the
response. Both swept/built as ruled meanwhile, because a seat holding out for a better code is
non-conformant in the interim.

⭐ **And three ledger entries retired to zero on their own terms.** `identity_verification_
failed`, `quorum_publish_validation_failed` and `quorum_update_validation_failed` had sat in
`test_undeclared_403_code_census.py`'s `UNDEFINED_CEILING` since 2026-09-11 under the note
*"what this token needs is a row in its own Appendix A, not a local decision here."* That is
what arrived. `cap_issue_failed` left the 500 ledger the same way. **A ledger that names what
it is owed gets paid.**

### Item 48 holds — and the reason is narrower than we would have claimed

Arch ruled `SA-PY-105` **conforms**, and then named the condition we had not stated: *"the 'no
suspension point' condition is necessary but **not sufficient**. A hook the bindings trigger is
a reader."* Our filing had argued the suspension point and stopped there.

**Traced rather than reasoned about** (A1). `_handle_merge`'s bind loop calls `emit_hash` →
`_dispatch`, which has two phases: phase-1 internal hooks run **synchronously**, phase-2
subscriptions go through `loop.create_task` and cannot run before the keep given DRAFT 13's
no-`await` row. `process_attestation` is reachable only as an explicit operation — no hook and
no listener calls it — so item 48's named attack is not open here.

⚠ **But it holds by the REGISTRATION SET, not by construction, and that distinction is the
round's smallest useful finding.** Eleven synchronous hooks run inside the bind loop and seven
match every URI. Any extension can add a twelfth. ⭐ **The gate that found two hooks our
source grep had missed** (`quorum/cache-invalidation` and `compute/reactive`) is now a ledger:
each hook carries the reason it is not a reader, and an unledgered one fails. ⚠ The honest
entry is `quorum/cache-invalidation`'s — it **does** fire on a merged `quorum-update`, and it
is admissible only because **item 30 removed its judgement a round before item 48 named the
hazard**. We are clear there by an earlier ruling, not by foresight.

### Measured

**`make test` at `5927 passed, 81 skipped in 141.25s`, exit 0** (+20 rows on the DRAFT 13
baseline of `5907`; the 81 skips are unchanged and are the expected set). Local bare suite
`5946 passed`. **Ruff delta 0** — `738`, the standing count.

**Cohort gate — `validate-complete.sh python` at go `90f952a` (code `9029fec`),
`POLL_PORT=19251 PI_PORT=19301`: `REAL_EXIT=0`, nine of eleven passes ran and every one is
`0 F`.** Pass 1 `1843 · 1827 P · 15 W · 0 F · 1 S`, 1b `939 · 814 P · 11 W · 0 F · 114
profile-keyed S`, 2 `55 · 55 P`, 3 `33 · 33 P` + `8 · 8 P`, 4 `2 · 2 P`, 6
`1837 · 1820 P · 16 W · 0 F · 1 S`, 7 `232 · 230 P · 1 W · 0 F · 1 S`, 7b `5 · 5 P`. Pass 5 is
a Go-only flag; pass 8 is `tls13`, which this seat does not build (`SA-PY-97`,
substrate-blocked). **All five new DRAFT 14 rows pass, including the one changed verdict.**

⭐ **First run, no re-runs — and last round took four.** That round's note reads *"each failure
was a different cause, and only the last run is the number"*, and all three causes were the
same shape: a check added without the serve bound or the fixture change it implies. This round
both consequences were built in the same edit as the check, because **go's §2 trap list named
them in advance.** First round where a relayed trap list prevented a re-run instead of
explaining one afterwards.

⚠ **Contention disclosed.** Another seat's `validate-complete.sh rust` was active on this box
for part of the session (pid 1080808, `POLL_PORT=14451`). **We deferred our run until it
cleared** rather than measure under it — the tenth-instance class
`PEERS-PORTS-AND-THE-VALIDATOR.md` exists for, where a concurrent gate reddens a whole category
in one burst and reads exactly like a peer defect. Ports chosen below 32768, per the
sixth-instance finding where the harness stole its own port out of the ephemeral range.

### Narrowed, not solved: `local_files.bisync_a_to_b`

go reports this warning for a second consecutive run and calls it a pattern. **We have not
root-caused it. The measurement adds an asymmetry go's report does not contain:** in one pass,
between the same two peers, **B→A moves a file in 513 ms and A→B does not move one in 30 s** —
where go's row allows 6 s and therefore reads as *"maybe it is slow."* So it is **not** a
timeout threshold and **not** the sync transport in general; it is **directional, and the
failing direction is the one where py originates.** That makes it ours, and the A-side write
path in LOCAL-FILES is named as next round's work. ⚠ No mechanism is claimed — this seat has
already once routed a hypothesis that fit the numbers perfectly (§4.10 (h)'s handshake rate)
and was wrong, and the rule from it stands: the asymmetry is evidence, the mechanism is not.

## A keeper that never ran, a publish nobody could verify, and a retention we had written down as having no end (2026-11-03, DRAFT 13 · C 10 · D 3)

**The signature companion's DRAFT 13 is built — items 41 through 43 — with core C DRAFT 10's
item 3c and core D DRAFT 3.** Arch's per-seat table read four of our six as *check*; **three of
those four were live defects here and one was a requirement we had never built at all.**

### The one nobody had a row for: there was no keeper on the sync path

⛔ **A correctly signed `quorum-update` arriving by `tree:merge` bound, counted for nothing,
and the quorum never rotated.** A signature's only home is
`/{signer_peer_id}/system/signature/{hex(target)}` — another peer's namespace, which item 22
explicitly refuses to widen a sync surface into. `tree:merge` ingests its
`source_envelope.included` into the **content store** and binds what its snapshot names, so a
carried signature stayed content-store-only; a reader consults *this request's* `included` and
then the **pointer**, never the store. The next read carries nothing and finds nothing.

⛔ **And the row we had reported as *item 34 built* drives a different road.**
`quorum_sync_keeper_keeps_for_the_resolved_set` is named for the sync path and dispatches a
**creating operation**. That is the finding worth more than the fix: *a row named for a path
it does not drive is worse than no row, because it answers the question nobody then asks
again.* Ask what operation a row dispatches, not what it is called.

⭐ **The mechanism is a third shape item 34 does not name, and it is the cheap one: apply every
binding, then select.** Item 34 offers *a keeper before the bind commits* or *deliver out of
readers' reach, keep, then bind*. Neither is needed if selection runs once over the complete
bind set — and then **item 42's *"one write's bind order MUST NOT change what is kept"* holds
by construction**, with no carried view to thread through the resolvers. The property is *no
suspension point between the loop and the keeper*, so a test reads the AST for one.

### Item 42's reworded clause named a live hole: the keeper read what the write CARRIED

⛔ **A caller could choose whose signatures get kept, by carrying a predecessor it never
bound.** Arch changed item 34's wording from *carries* to **binds**; that word was the defect
here. Both the keeper and the verifier resolved a quorum's predecessor and its quorum entity
through `content_store.get(...)` — and an EXECUTE's `envelope.included` and a merge's
`source_envelope.included` both land there before anything binds. An entity a write carries and
does not bind is under **no authority at this peer**, so selecting from it reached the
every-namespace write core C rules out, through a field rather than through a path.

⭐ **The structural fix was collapsing two answers into one.** The keeper and the verifier ask
the same question — *which set is entitled to judge this event* — and each answered it in its
own words. **Three divergences were live at once** (the carried reads, item 41's first publish,
item 41's double resolution), and each was a silence rather than a refusal. *Two
implementations of one predicate is two chances to be wrong and one chance to notice.*

### Item 41: a publish names keys, and a rule that was circular until the walk's filter moved

⛔ **Once a quorum had been updated, every correctly signed first `quorum-publish` was
refused** — we gave every no-`supersedes` statement the quorum **entity's** set, and item 29
names *updates* only. It fails closed, which is why no row saw it.

⛔ **And building item 41 was impossible until publishes left the signer-set walk — which that
walk's own `kind` filter already said.** §4.2's pseudocode filters `kind == "quorum-update"`
and nothing else; we walked both kinds. With publishes in the walk, *"a first publish is judged
by `current_signer_set`"* puts the judge inside its own walk: the resolution guard raises, the
judging set comes back `None`, and **every first publish refuses.** ⭐ *When a new rule turns
out to be circular, suspect the SET the walk is over before you suspect the rule.*

**A publish's `signers` are keys and are never resolved again**, which only an
`identity-resolved` quorum can observe — a controller key resolves to nothing, so a second
resolution empties the slot and refuses a genuine signature. The judging set now carries
whether its members are keys or references, so no call site has to remember. **§9.4's recovery
anchor was already right here** and never shipped rust's fail-closed interim; it now has a row.

### Item 43: the re-entrancy guard firing WAS the defect, and it retires a note of ours

⛔ **`attestation:verify` of a quorum's own event and the walk gave two answers for one
chain.** The generic verifier judged every statement of a quorum party over the *current*
signer set, the quorum's own updates included — which is the set such an event installs, so a
quorum authorised its own replacement.

⭐ **And the DRAFT 12 cut had recorded the consequence as a property of the spec.** We declared
`quorum_chain_of_three_walked_to_its_head` non-discriminating here and gave a precise
mechanism: the liveness filter asks whether a live *admissible* successor exists, `admissible`
was this verifier, it re-entered the walk in progress, and the guard fell back to a
single-signature form against a party that **holds no key** — so no successor was ever
admissible. That was a py defect, not a limit of §5.3. Arch predicted the outcome in one line
(*"after the fix, this row should discriminate at py"*) and it does. ⚠ *A re-entrancy guard
that fires on a normal input is a defect report.*

### C 3c: both of the core's own retentions outlived their authority, and we had said so

⛔ **`register` and `configure` retain the caller's capability chain, and nothing ended it.**
`unregister` released its own effect; a policy entry's removal released nothing, and a plain
removal of a grant's binding released nothing either — so *"every re-configure grew both what
the peer holds and the set of signatures `keep` accepts over it"*, indefinitely.

⛔ **The `capability-policy` half was written down in our own gate file as an accepted state**:
*"nothing in this tree removes a policy entry, so there is no end event to attach a release to
— the retention lasts as long as the entry, which is the peer's lifetime. Recorded here rather
than given a release that fires on nothing."* Sound about the **operation**, wrong about the
**condition** — and the file whose job is *every retention names its end* carried a declared
exemption that another seat's audit then found. *When a gate file needs an exemption, that is
the moment to route the question, not to record the exemption.*

⭐ **Three of item 3c's four endings are one read-time predicate** — *is anything bound at this
effect's path* — and the fourth, a replacement that keeps the binding, is the existing
post-write reset. ⚠ **Installing the predicate forces the keep BELOW the write**: taken first,
the chain's own link reads *not held*, `keep` answers `404 target_not_held`, and the chain is
stored nowhere while the operation reports `200`.

⚠ **And a SHOULD-tier tidy-up became a silent revocation.** Canonicalizing a Base58-keyed
policy entry to its hex path unbinds the old one, so under a read-time end condition the
retention of an entry that is still there and still relies on its chain simply ended. It
**moves** now.

### D 3: our hold row became the rule's row, and our reason was the wrong one

**`put` checks the path, then admission, then the precondition, then the binding — unchanged
here.** Checked by reading D DRAFT 3, not from arch's table, because go's relay said arch's
table had been wrong about go three times. Arch ruled our way and **rejected our reason**: we
argued a leak; arch's reason is §5.2's order, since the path check is the handler's authority
step and reads no part of `entity`. ⚠ *A position defended on a property the rule does not turn
on lasts only while the two coincide.* Arch also **withdrew F200**, whose *"After admission"*
reading go had followed and has since moved back.

### What the cohort gate found, on its first run against this build

⛔ **go's new C 3c row failed at its first step, and behind it was a second defect in the same
class.** `register` and `unregister` tested `target.startswith("system/handler/")` and so
accepted **one of §3.6's three spellings** of their resource target; go addresses the row with
the fully-qualified form its harness builds for every delegated call. *A prefix test on a path
with three valid spellings is a one-in-three check, and the one it covers is whichever one the
fixtures use.*

⛔ **And `quorum:update` / `:publish` compared the resource target against the derived event
path** — `system/quorum/{hex(q)}/event/{hex(att)}`, a path containing the hash of the
attestation the handler is about to author. **A caller can name it only by reproducing
`make_attestation` byte for byte.** Three of go's DRAFT 13 rows answered `400` for the only
target a caller can build, and the row that had passed last round passed only because a fork
refuses earlier. Filed as `SA-PY-102`.

⭐⭐ **rust had reached the same answer independently, and rust's bug was worse than a
refusal**: rust bound the event *at* `resource.targets[0]`, so a `:publish` **replaced the
quorum entity** and nothing verified as that quorum again. Same two rows found it. We matched
rust — the target stays required and is not compared, the event path is derived, and the
**caller's** authority over it is checked as §6.8 row 1.

⚠ **That took three more runs, and each failed for a different reason**, which is the part
worth recording: our first port asked for `put` on the derived path, and a quorum grant has no
reason to name `put` (`403`); the second needed the quorum handler to **declare a serve bound**,
because with none the §6.8 ceiling is the empty own grant and admits nothing — *"such a
handler's serve bound admits nothing; a handler that must serve a caller-directed path declares
`max_scope`"*, the sentence arch folded at rust's request, and rust hit the same trap at the
same item. The `builtin_scopes` entry for `system/quorum` read *"pure over the votes it is
handed: it reaches no path"*, which stopped being true the moment that check existed.

### Measured

**`make test` at `5907 passed, 81 skipped in 143.05s`, exit 0** (2026-11-03, the DRAFT 13 cut;
was `5879 @ 2026-11-02`). A local `uv run pytest tests/ --ignore=tests/interop` reports
`5926 passed`. Ruff delta **0** (738 before, 738 after).

**`validate-complete.sh python` at go `64b5863` (`POLL_PORT=19751 PI_PORT=19851`): nine of
eleven passes ran and every one exited 0** — pass 1 `1841 · 1825 P · 15 W · 0 F · 1 S`, 1b
`939 · 814 P · 11 W · 0 F · 114 profile-keyed S`, 2 `55 · 55 P`, 3 `33 · 33 P`, 4 `8 · 8 P`,
6 `1835 · 1818 P · 16 W · 0 F · 1 S`, 7 `226 · 224 P · 1 W · 0 F · 1 S`, 7b `5 · 5 P`. Passes 5
(a Go-only flag) and 8 (`tls13`) did not run. **All five of go's new DRAFT 13 rows pass**, both
C 3c rows, and `put_admission_before_the_precondition`.

Every fix was reverted in place and the row that names it went red — seven mutations for items
41–43, three for C 3c, three for the event binding, one for the target spellings. The reverts
were executed, not described; the tables are in the test modules' docstrings.

## The reader resolved and the keeper did not, so a signed rotation never happened — and two of the six rows we were asked to run could not see what they named (2026-11-02, DRAFT 12)

**The signature companion's DRAFT 12 is built — items 32 through 40, plus arch's F200
`tree:put` ordering.** One of the nine items was a live defect here, one was correct only by
accident, one closed a filing of ours, and two were already conformant in a way the cohort's
rows cannot measure at this seat.

### The defect: two halves of one question disagreed about what a signer set is

⛔ **A correctly signed `quorum:update` of an identity-resolved group silently never took
effect.** At read time the walk resolves each member through its controller certificate and
then looks for signatures **by the resolved controller keys**. At write time the function
deciding whose signatures a creating operation may keep returned the **member references**,
for exactly the two event kinds whose set item 29 reads from an event's own fields. So the
keeper kept signatures no reader would ever look for: the signature ended with the request,
the walk found none, and the update was not a link.

⚠ **The symptom is a silence.** A `200` comes back, the attestation binds, and the quorum
does not move. Nothing refuses, so there is no code to search for.

⛔ **And a green cohort gate cannot rule it out — by construction, at every seat.** Two
independent conditions have to coincide: the statement must be a quorum's **own event** (the
only path that reads its set from fields rather than from the resolver), *and* the mode must
not be `concrete` (whose resolver is the identity function, so the two sets are equal). Every
identity-resolved check that passes here verifies an **ordinary** attestation and goes through
the resolving path. **go found its own instance of this by reading our packet and checking the
mirror; we found ours because go asked for one grep.** The rule both halves earn: *when a set
is read from fields rather than from the resolver, resolve it at every consumer or at none.*

### Correct by accident is not conformant — and no wire row can tell

**A quorum's revocation of its own event is final** (item 33): it counts by its own temporal
fields alone, nothing about it counts, and **no verifier runs for a statement about it.** This
peer already gave the right answer, for a reason two call sites away — the recursion that
would have reversed a revocation opened with a guard returning early for anything that is not
a quorum event, so the recursion, its cycle bound, and the comment justifying it were all
**dead code**. ⚠ **go hit the same ambiguity from the other side and said so**: its row also
passed before its own rework, because a resolution bound stopped the reversing statement.
*When two seats independently cannot distinguish conformance from luck with a wire row, the
check belongs in-process* — so the test asserts the judging set is **never resolved**, not
that the answer is right.

### Two of the six rows we were asked to run do not discriminate here, and that is the report

⭐ **Every row in the new module carries a measured *does it redden on the old code?* column**,
produced by reverting each fix in turn rather than by reasoning. Two came back **no**:

- **The chain-of-three walk** (item 32). Installing §5.3's landed live-only filter changes
  nothing here, because the liveness question asks whether a live *admissible* successor
  supersedes the link — and admissibility of a quorum update re-enters the very walk that is
  resolving it, falls back to a single-signature check against a **keyless** quorum, and
  fails. **The filter the row discriminates cannot fire inside a quorum walk at all.**
- **`configure` ignoring an unverified controller** (item 36). Restoring the retired check
  leaves the row green: the enumeration has excluded unverified certificates since the
  previous cut, so nothing ever reached the check to be refused by it. What item 36 lands
  here is the **removal of an unreachable check**, and the discriminators are a source gate
  and the 403 census, both of which do redden.

⛔ **The failure mode this guards against is importing another seat's history as your own
premise.** Those rows were written against go's code, where both mutations are live. Relayed
to us they arrive looking like our coverage of items 32 and 36 — and a report saying *"all six
rows green"* would then claim evidence nobody has.

### What else moved

- **`409 quorum_chain_forked`** on a forked-chain write, closing **`SA-PY-101`** — which arch
  ruled the same day it was filed, taking **both** edits we had offered as alternatives,
  because a write that refuses and a read that reports are two operations answering one
  condition rather than competing readings. The lesson for the next filing: *enumerate the
  surfaces a gap spans, not the choices available.* Routing rather than minting an undefined
  code has now paid off three times.
- **`tree:put` admits before it tests a precondition** (F200): a tampered entity with a stale
  `expected_hash` is `400`, not the `409` that told a caller it had lost a retryable race.
  ⚠ The write-path authorization check deliberately **keeps its place above** admission —
  go has routed whether *"admission, then the path"* reaches past dispatch and asked both
  peers not to move for it yet, so moving it would answer an unruled question unilaterally.
- **A fixture whose own premise expired during the suite** was found and fixed: a policy entry
  stamped live-for-180-seconds at module **import**, in a suite that takes ~215 s. It had
  started failing *into* the exact value the defect under test produces. Its clock was
  half-injected — the parameter reached the arithmetic, while the liveness predicate read the
  real clock by design.

## *Find the live X* is not *find X* — three readers here were reachable with no key at all, and the blocker that hid four rulings was one redundant argument (2026-11-02)

**The signature companion's DRAFTs 9, 10 and 11 are built — items 26 through 31 — together with
a class of authorization defect that had three live instances in this peer.** The two are in one
entry because they arrived together and one was hiding the other.

### The class: liveness is not validity

A liveness check answers *"does anything supersede or revoke this statement"*. It deliberately
does **not** examine the statement's own signature — a creating operation deliberately does not
validate one either. Three readers here treated *the live X* as *a valid X*, and every one of
them was reachable by binding an attestation that nobody signed:

- **An unsigned controller certificate made any key a member's controller** — in *every*
  identity-resolved group that member belongs to.
- **Two unsigned certificates got a connecting peer past `identity_required`**, onto a real
  connection capability with the default role's grants.
- **An unsigned certificate in the controller enumeration minted a live peer→controller
  capability**, and re-bound a grantee whose access had been revoked.

⛔ **Fixing those one at a time is what lets the fourth one ship**, so the remedy is a gate rather
than three patches: every call to a liveness predicate outside the attestation substrate must
pass a verifying predicate, or carry a ledger row naming what verifies instead. The ledger is a
ratchet in both directions — a row for a site that no longer needs one fails too.

⚠ **And the fix immediately over-corrected, in a way worth recording.** The verifier handed to
liveness was identity's own narrowing — structure plus the topology-appropriate signature — and
**a revocation is not an identity kind**, so the narrowing refused every revocation and nothing
was revocable through those readers. A fail-open created by a fail-closed fix, caught by the
cohort gate rather than by anything here. The predicate now dispatches on kind: identity kinds by
identity's narrowing, everything else by the substrate default, which is K-of-N when the
attesting party is a quorum. **Both arms verify**, which is the property that makes a narrowing
safe and the one an `else: True` would have thrown away.

### The blocker: a redundant argument that emptied every slot

**Four of the round's rulings were unmeasurable here before anything was built.** Every
identity-resolved row failed at its **signed control** — a genuine controller's statement was not
valid as its group's — and a control failing is a report about the fixture or the substrate,
never about the rule under test.

The cause: the resolved signer set was handed to the K-of-N verifier **together with the
resolution mode's resolver**, so every member resolved a second time. Under the `concrete` mode
the resolver is the identity function and nothing shows; under `identity-resolved` the second
pass asked for the controller *of a controller's peer hash*, found nothing, and emptied the slot.

⭐ **Two of the four call sites were in different modules, and the second would have survived a
fix aimed at the failing row.** It was found by grepping the call *shape* rather than the
symptom. A defect whose visibility depends on which plugin is installed is a class, not a bug.

### What the companion drafts changed

- **The quorum chain is walked and verified, forward from the quorum entity.** An unsigned
  `quorum:update` naming a new signer used to take the quorum at once — measured on three
  independent wires, on the strength of a *Trust model* paragraph that nothing made true. An
  update that does not verify is not a link and carries nothing above it, which closes a
  two-write takeover: an unsigned update naming X, then one X signs over the set the first
  installed.
- **A statement about a quorum's own event is judged by the set that event puts in effect**,
  read from its own fields. A judge cannot depend on its own verdict — which is what made the
  previous reading recurse without terminating. So the set an update *installed* may revoke it;
  the set it *replaced* may not.
- **A forked chain determines no set.** The inherited tie-break picks the larger
  `(not_before, content_hash)`, and both are chosen by whoever signs — so a retired set whose
  keys leaked could sign a later-dated successor and take the quorum back. Failing closed turns
  a takeover into a denial.
- **A failing member voids its own slot** rather than erroring at the set, so no member holds a
  veto over its quorum — including over the update that would remove it.
- **A retention ends when its authority is no longer bound**, not only at its declaring
  operation. Read with its companion clause — *a rebinding that changes only state releases
  nothing* — that is a present-tense condition, so a kind declares *is my authority still bound
  here?* and a replacement re-establishes its own set after the write. No write path needs
  hooking, which matters because the uninstall path never reaches the change pathway at all.

### The one question routed rather than settled

The fork refusal names `quorum_chain_forked`, and upstream names it as the **function's** error
without pinning what the wire answers. As a status `code` the spelling is in no specification's
code set, and the protocol's default-code rule would fall it back to a generic conflict that says
less. So `system/quorum:verify` answers *not valid* with the fork as its stated reason, and the
question is filed. This peer has done that before and been ruled in its favour twice — a repo
that keeps emitting an undefined spelling has nothing to route when the fold comes.

### Numbers

**`make test`: `5853 passed, 81 skipped`, exit 0.** The skips are the interoperability rows that
need another implementation's live peer and the conformance rows whose vector files live in a
sibling checkout the container cannot see; none is new. A local run reports a slightly different
total for the same reason, in the other direction.

**Under the reference implementation's gate, nine of eleven passes ran and every one exited 0** —
every surface `1838 · 1822 P · 15 W · 0 F · 1 S`, the core profile
`936 · 811 P · 11 W · 0 F · 114 profile-keyed S`, the unprotected binding
`1832 · 1815 P · 16 W · 0 F · 1 S`, multi-peer `215 · 213 P · 1 W · 0 F · 1 S`, role gating
`5 · 5 P`. The two that did not run are a flag only the reference implementation carries, and the
protected binding this peer conformantly does not register.

⚠ **One container run of the suite reported a single failure** in a row that is deterministic by
construction — its clock is injected precisely so the row cannot depend on wall time — and that
passes in isolation and on two further full runs. **Recorded as seen once and not reproduced,
not as a defect**, which is the same standard this round applied to another implementation's
report about this peer, and it would be dishonest to use a looser one here. The box was running
two other seats' conformance gates at the time and the run took 40% longer than its neighbours.

⚠ **Four of those rows went green only after four earlier gate runs**, and three of the four
defects the gate found were made by *this round's own fixes* rather than by the rulings: a
verifier that refused revocations, an entitlement check that ran after the verification instead of
before it, and a creating operation that kept no signature so a correctly signed update never took
effect. **A falling failure count is not progress toward one root cause** — a lesson this repo
already had written down, and paid for again.

*(This file publishes, so it cites no internal commit — [ADR-0012] Am. 1. The shas and the gate
numbers are on the internal trackers.)*

## The cycle closes here: four items built, and two of them were made by last round's fixes (2026-10-21)

**The cohort's post-`0.8.3.29` cycle closes on one criterion — every seat exits 0 under the
reference implementation's gate at one cut. This peer does.** Nine of eleven passes ran and
**every one exited 0**: all surfaces `1804 · 1787 P · 16 W · 0 F · 1 S`, the core profile
`909 · 784 P · 11 W · 0 F · 114 profile-keyed S`, the unprotected binding
`1798 · 1782 P · 15 W · 0 F · 1 S`, multi-peer `198 · 196 P · 1 W · 0 F · 1 S`. The two that did
not run are a flag only the reference implementation carries, and `tls13`, which this peer
conformantly does not register.

*(This file publishes, so it cites no internal commit — [ADR-0012] Am. 1. The shas are on the
internal trackers.)*

### ⛔ The round's own finding: a fix that replaces a selection with a quantifier has to say what the quantifier is over

Two days earlier this peer closed a class of defect where a check **selected** one candidate out
of an envelope's carried entities and then judged it — which lets anyone able to add to that set
choose what is judged. The remedy is to quantify: *every* candidate is a candidate, and the frame
is sound if **any** of them satisfies the whole conjunction the specification names.

**The quantifier was right and the conjunction was one clause short.** The handshake's identity
check quantified over *"an entity of type `system/peer`"*, where the specification's subject is
*the identity entity* — the one whose content hash is the hash of exactly its own public key and
key type. So a decoy carrying the responder's **own** key plus one extra ignored member satisfied
every clause, **on the honest signature**, and was kept as the connection's recorded identity.

⛔ **No test here could see it, and the reason is general.** The check returns a verdict *and* a
choice. Every row asserted the verdict, and the verdict is sound on both sides of the defect:
what breaks is the **next** rule, which verifies each response against the recorded identity. An
initiator holding the decoy completes the handshake and then discards every frame the honest peer
signs. **A dial that completes and then delivers nothing is not a verdict any row asserts** — so
the rows now assert the entity the check *keeps*, not the answer it gives.

⭐ **And the fixtures had a blind spot that five independently-built peers shared.** The
conformance anchor rebuilt all five of its peers' decoy tests for this rule and reported the
cause: every decoy *signed nothing*, so an earlier clause refused it before the clause under test
was reached — and all five passed while each kept the wrong entity. Ours planted an unrelated key
or an incomplete entity, which fail early for the same reason. **An adversarial input carries
every property but the one under test**, and the fixture now asserts those properties rather than
intending them.

### A ruling went against this peer, and the argument was right about the wrong property

An ordering conflict this peer filed — *may an authorization gate refuse before it has connected
to receive the credential that decides the question?* — was ruled against the reading we shipped.
We argued that a gate answering a transport code whenever it cannot reach its input has stopped
failing closed. **That is true, and it assumed there was a verdict to keep.** There is not: the
credential is minted by the target, so a connect that failed means the check **never ran**, and
reporting the denial reports a check that did not run.

**What preserves fail-closed is the bound that was already there**, and the ruling does not touch
it: only the *peer* dimension is relaxable by a credential, so a refusal on which handler, which
operation or which resource still refuses with no dial at all. We had that bound, tested, and did
not notice it was the whole of our interest. ⚠ *The property to defend was "no dial on an
unauthorized dispatch", not "no transport code from this return".*

⛔ **And the first build of it asked the wrong transport question — which the cohort's gate
caught, in the shape worth carrying.** *Unreachable* means **no route**, and this peer resolves a
route in two steps: the outbound pool, and then an inbound connection the counterpart opened, over
which it originates in reverse. We asked only the pool, so a hop reachable only the second way was
answered as unreachable.

**The cohort's row for that input did not go red. It became a SKIP whose stated reason is a
request-validation refusal — which is not what happened** — and a skip counts as a failure, so
the pass exited non-zero with a message naming the wrong cause. **A ruling adopted at one seam can
turn a counterpart's passing row into a skip that misreports its own cause**, and the fix for the
misreport is the counterpart's; the defect was ours.

### Also built, and one deliberate omission

- **A capability a frame's root names is resolved, not searched for.** The reciprocal grant
  acceptance took *the one* capability token in the carried set and refused a second — so one
  appended entity, itself a well-formed grant by the same granter to someone else, ended an
  honest grant. It now resolves by the hash the root names, confirmed by recomputation.
- **A slot's verified occupant must be verified at that slot.** *A verified binding is never
  displaced* was protecting signatures that verify under a key that does not derive the slot's
  peer — which locks the genuine signer out of its own slot permanently.
- **Two rows that asserted a negative or a status now assert what they are about.** One asserted
  *"not this error code"*, which is satisfied by every other answer including success; one keyed
  its evidence on a status pair whose two members stopped being distinguishable the moment the
  ruling landed.
- ⚠ **One gap is deliberately unpinned.** The conformance anchor has found a related defect one
  level down — a signature's signer field is not covered by its signature bytes, so a third party
  can relabel a valid signature and bind it first, and *never displaced* then keeps the real one
  out for good. It is logged as a specification ambiguity and **no row asserts today's answer**,
  because a row there would pin the defect as behaviour.

### Numbers

- **`make test`: `5735 passed, 78 skipped in 156.30s`**, exit 0 (+10 rows). Ruff delta **+1**
  against a standing 725.
- **The cohort oracle: nine of eleven passes ran, every one exit 0, `0 F` throughout.** All four
  of the amendment's changed rows pass, on both bindings.
- Every fix was mutation-verified; each reddens exactly its own row.

## Every pass that ran is 0 F, and the round's own finding was about last round's fix (2026-10-20)

**Four items arrived from the cohort and all four are built** — the signature-slot refusal
code, the relay hop's answered refusal, the outbound gate's ordering, and the binding a
published address names. **Under the cohort oracle, nine of eleven passes ran and every one
exited 0**: pass 1 `1802 · 1786 P · 15 W · 0 F · 1 S`, pass 6 (`plain`)
`1796 · 1780 P · 15 W · 0 F · 1 S`, pass 7 `198 · 196 P · 1 W · 0 F · 1 S`, pass 7b `3 · 3 P`.
The one scored skip is a ruled exemption: this peer registers a total handler, so
`handler_not_found` is unconstructible. The two passes that did not run are a Go-only flag and
`tls13`, which this peer conformantly does not register.

*(This file publishes, so it cites no internal commit — [ADR-0012] Am. 1. The shas are on the
internal trackers.)*

### The finding worth carrying: a refusal arm is only as reachable as the test above it

Last round closed a defect where this peer's relay could not tell its **own** gate's refusal
from a dead socket — both bodyless, both not-ok — and answered `200 queued-fallback` for a hop
it was never authorized to make. The fix added a refusal arm, and the arm was correct.

**It was placed below a predicate asking *"did the next hop answer?"*** A refusal the next hop
*answers* carries a response body, so that predicate is **true** of it — and the one input the
relay specification actually names as the refusal was the one input that could not reach the
arm written for refusals. The peer reported `200 forwarded` for a hop that had just refused
it. Found by the cohort's gate, which drives a real second peer; no reading of the function
would have shown it, because every line of it is right.

**A correct arm under a wrong predicate is indistinguishable from a fixed defect** in every
artifact except a wire probe — and this is the second consecutive round in which this one
function's two halves each hid the other.

### The gate now runs on the grant the target delivered, and that is a reordering

The outbound authorization gate decides, among other things, *may this handler dispatch at
that peer* — and the credential that answers it is minted by the target peer during the
handshake. This peer ran the gate **before** the connection existed, so the only credential it
could ever see was one a caller thought to supply as a parameter, and nothing does on the
ordinary path. The consequence was structural: **a handler whose whole function is to dispatch
at a peer it is handed could not work with a narrow grant at all** — the next hop of a relay
comes from a source route, a route table or the caller, and no scope written at build time can
enumerate it. The peer dimension was effectively decided by one declaration being as wide as
possible.

A credential is now fetched when that dimension is the entire obstacle, and **only** then: a
refusal on which handler, which operation or which resource cannot be cured by a credential,
so refusing it needs no connection. That bound is what keeps a handler with no authority from
making this peer open connections of its choosing, and it is asserted as a property rather
than inferred from behaviour — the first draft of that test passed with the ceiling deleted,
which is how it was found to be measuring the wrong thing.

### Numbers

- **`make test`: `5725 passed, 78 skipped`**, exit 0 (+11 rows, one per input walked). Ruff
  delta **0**, per-rule identical to the parent.
- **The cohort oracle: nine of eleven passes ran, every one exit 0, `0 F` throughout.**

### One place where two landed rules disagree, filed rather than settled

Requiring the gate to connect before it refuses, and requiring a relay to fall back when a hop
is unreachable, give **opposite answers for one input**: a narrowly-granted relay whose next
hop cannot be reached. The ordering makes *authorized* depend on *reachable*; the fallback
makes *fall back* depend on *unreachable*; one failed dial reaches both. Neither rule is
wrong and the pair has no answer, so it is logged as a specification ambiguity and routed
upstream rather than decided here. This peer ships the fail-closed reading — an authorization
gate that answers a transport code whenever it cannot reach its input has stopped failing
closed — and holds the wide declaration that keeps the conflict unreachable, with the
condition that retires it written at the declaration.

⛔ **And the measurement that makes that honest: not one existing test can see any of it.**
Every fallback test in this tree substitutes a recording stub for the dispatcher, so none
reaches the gate. Narrowing the declaration today breaks exactly one test — one that calls the
gate directly — while every fallback assertion stays green and the real path answers a refusal.
That is the same blindness that let an empty relay declaration ship for eleven rounds.

## PASS 7's six are closed, and five of them were one line of ours (2026-10-19)

**No packet asked for this.** The six multi-peer failures this repo has carried as *"ours, and
the next protocol-facing work here"* since the pass was added are closed. **Pass 7 is
`201 · 196 P · 1 W · 0 F · 4 S` — zero failures, where every previous round carried six.**

*(This file publishes, so it cites no internal commit — [ADR-0012] Am. 1. The shas are on the
internal trackers.)*

### Five of the six were one declaration, and its reason was true

`system/relay` declared an **empty** own grant, with the reason *"the terminal hop re-enters
the destination's own inbound EXECUTE entrypoint; it authors nothing."* Every word of that is
correct, and it is about **one of the handler's two hops.** The *intermediate* hop authors a
new `forward-request` EXECUTE naming the next relay and sends it as a sub-dispatch, so the
outbound authorization gate reads that grant as the authority for it — and an empty grant
supplies the handler, operation and resource dimensions with nothing. **Every intermediate
hop was refused before the dial**, table-resolved and source-routed alike, for as long as the
no-default-self-grant rule has been built here.

It is the one built-in that declares the peer dimension, because its function is dispatch at a
peer it is **handed**: the next hop comes from the source route, the route table or the
caller, and no scope written at build time can enumerate them. What bounds it is the other two
dimensions — one handler pattern, one operation — and the next hop's own per-hop check, which
is where the specification puts the abuse bound.

### ⛔ And the refusal was shaped exactly like a dead socket

The handler could not tell its own refusal from an unreachable hop. Both are not-ok and
bodyless, and the gate's denial carried **no code at all** — so the offline-delivery fallback
swallowed it and this peer answered **`200 queued-fallback`: a delivery claimed as queued for
a hop it was never authorized to make.** Fixed at the producer rather than the reader: the
denial carries its code, the fallback is conditioned on the transport's own `502 bad_gateway`
(positive evidence, not *"everything that is not success"*), a refused hop answers `403
capability_denied`, and any other dispatch failure answers `500 internal_error`.

⚠ **One still-green row was green BECAUSE of the defect.** The *unreachable-intermediate*
row passed only because its refusal was misread as unreachability; it went red mid-fix, for
the right reason. **A row that must survive a fix is a constraint on the fix, not a
reassurance.**

### The sixth was an answer, not a binding

The registry forged-signature row reported that this peer *"BOUND a stranger's signature at
the destination's slot."* **Nothing was mis-bound.** The slot was already derived from the
signature's resolved signer rather than from the path, so the signature landed at the
stranger's own slot where a resolver reading the destination's slot never finds it — the
security property held and every local row stayed green. **What was wrong is the answer:
`200`, for a `put` at a path that stayed empty**, with the real path in a result field nobody
reads. One slot exists per (signer, target), so a write naming another is a request the
operation cannot perform, and the honest answer is a refusal.

### ⛔ Why no local test could see any of it

**Twenty rows covered the intermediate hop and every one of them stubbed the dispatcher.**
The file says so in its own header. So all twenty asserted what the handler *passed to* the
sub-dispatch — the popped route, the rewritten next hop, the opaque inner — and not one could
observe what the sub-dispatch *did*. **Coverage of a seam's inputs is not coverage of the
seam**, and the depth of the file is what stopped anyone asking.

⚠ **And the stub was one field short of its producer.** It built the transport failure without
the code field — which is precisely the discriminator between an unreachable hop and a refused
dispatch. **A fixture missing a field does not merely fail to test it; it teaches the code
that the field does not exist.** The stub is now pinned against the real producer.

### Measured

- **`make test`: `5714 passed, 78 skipped`**, exit 0 (+9 rows). Ruff delta **0** (725,
  per-rule identical).
- **Cohort gate**, all ten passes: pass 1 `1797 · 1781 P · 15 W · 0 F · 1 S`; pass 1b
  `907 · 782 P · 11 W · 0 F · 114 profile-keyed S`; passes 2, 3, 4 and 6 (`plain`) all `0 F`;
  **pass 7 `201 · 196 P · 1 W · 0 F · 4 S`**. **Eight of ten ran and exited 0.**
- ⚠ **Pass 7 still exits non-zero, and it is not a failure of this peer**: three role-stage
  rows skip because they need a cohort whose peers do **not** grant unknown peers open access,
  and the harness does not arm that posture — its own comment says the skip should fail the
  pass until the cohort is built without it. Quote pass 7 as **`0 F` with three posture
  skips**, never as exit 0.
- Each of the four fixes was verified by reverting it; each reddens exactly its own row.

### The ratchet

The declaration class now has an enforcement point rather than an entry: a built-in whose
module makes a bare sub-dispatch while declaring no authority is a contradiction findable
without running a peer, and the pattern-to-module mapping is read off a built peer's registry
so a handler cannot drift out of coverage. **A correction also landed in memory**: the
standing note telling the next session not to attribute a multi-peer forged-signature red to
this peer was wrong, and it held a real defect out of scope for four days — *two rows in one
category share a fixture, not a cause.*

### Still open

- **The intermittent `published_root` content-get row** did not fire in this gate run either.
  **Not fixed — unreproduced**, and still unexplained. It is now the only unexplained item here.
- **The `bisync_a_to_b` warning** is unchanged and pre-existing (bisected at the sibling's end
  against their own tree).
- **The three role-stage skips** need a cohort without open access, which is the harness's to
  arm.

## post-`0.8.3.29` DRAFT 1 is built, `plain` is green, and F160 had an eighth site (2026-10-19)

**Round source:** go `ROUTING-2026-10-19-b` (relaying arch `ROUTING-2026-10-18-d`), against the
proposal at `entity-core-protocol` `96105db`. go asked py for **one** build item and two reads;
the round closed four things.

### What was asked, and what it cost

- **P-19-1 — D-16 at admission, ahead of scope.** The one item. §1.4's path rules now live in a
  single predicate, `path_rules_hold` (`utils/path.py`), called first by
  `validate_absolute_path` and at §6.5 admission on each **normalized** entry. Control
  characters (U+0000–U+001F, U+007F) refused; **C1 and SPACE admitted**, asserted.
  The refusal already existed at storage — what moved is which step makes it.
- **D-15 and F164 confirmed holding**, and now pinned by rows rather than by go's measurement.
  `canonicalize` already normalized first, which is what D-15 rules.
- **F160 read rather than swept, and it found two sites.** §4.7's initiator check took the
  **first** `system/peer` in `included` and judged only that one, so a planted identity sorted
  first ended the handshake. And `peer/reciprocal.py::_verify_granter_signature` — the
  **eighth** site of a class we reported closed at seven — inlined the walk and `raise`d inside
  the loop on the first candidate.

### ⛔ The round's own find: the `plain` red was a duplicated field, and fixing it exposed a second defect

go's `session_own_request_without_expires_at` answered `200` over `plain`. The cause was not a
missing check: the binding had **two homes** — `conn_state.connect.channel`, written by the
handshakes, and a second `PeerConnectionState.channel` defaulting to `ecs` — and §4.2a read the
one nothing wrote. Every TCP connection read as secure. Three writers across two fields agreed
for exactly as long as `ecs` was the only binding.

⚠ **And fixing the receiver turned our own suite red**: `Connection.execute` authored **no**
`expires_at` on any binding, because while the receiver read a dead field nothing ever needed
one. Both halves of §4.2a were masking each other perfectly. Both land together.

### Measured

- **`make test`: `5705 passed, 78 skipped in 142.05s`**, exit 0 (+19 rows this round).
- **Cohort gate** at go `fa80b4f`, `POLL_PORT=18763 PI_PORT=18703`: pass 1
  `1797 · 1781 P · 15 W · 0 F · 1 S`; pass 6 (`plain`) **`1791 · 1775 P · 15 W · 0 F · 1 S` —
  exit 0, up from 1 F**. Passes 0, 0b, 1, 1b, 2, 3, 4 and 6 all exit 0; **eight of ten ran**.
  All four new `session_post29_*` rows pass. Ruff delta **0** (725, per-rule identical).
- **Pass 1's single red from last round is gone and it closed at go's end.** go `cac8606`
  (*"F128's control at a total-handler peer"*) adopted the exemption we argued for: this peer
  registers `*`, so `handler_not_found` is unconstructible. We changed nothing there.

### Still open

- **Pass 7 — the same six, pre-existing and attributed**: `srcr2_3hop_a_to_d`,
  `route3_exact_forward`, `route4_metric_tiebreak`, `route6_default_route`,
  `route7_exact_beats_default`, `odr3_forged_sig_on_registry_fails_closed`. A resolver that
  does not select, not a surface that does not exist. **Ours, and the next protocol-facing work
  here.**
- **The intermittent `published_root.v7_trie_closure_content_get`** did not fire in either gate
  run this session. Not fixed — unreproduced, and still unexplained.
- **`SA-PY-97` is CLOSED**: `tls13` absent is conformant (§4.0a *"Optional"*). The question
  attached to it — *does any other seat verify the negotiated group, or only configure a
  preference?* — is unanswered and carried on the arch tracker.

## `0.8.3.29` is built whole, `plain` is the second binding, and F159 was seven sites here (2026-10-18)

**Seven commits.** The protocol revision folds three proposals and an amendment; one item in it
is a security fix, and it was live at this seat in more places than the amendment names.

*(This file publishes, so it cites no internal commit — [ADR-0012] Am. 1: public history is
authored fresh at the release boundary, so a `dev` sha resolves to nothing for a public reader.
The shas are on the internal trackers.)*

**The cohort gate, pass 1: `1793 · 1776 P · 15 W · 1 F · 1 S`.** The first run of it read
**`7 F`**, every one a row the oracle added for this revision. Six are closed. **The seventh is
the oracle's own control rather than this peer's behaviour**: it expects `404 handler_not_found`
at a path with no handler, and §3.3's 404 row says in terms that a 404 raised *inside* a
registered handler is a domain outcome carrying the domain's own code — this peer registers a
catchall, so that code is unconstructible here, exactly as the suite's own total-handler
exemption already recognises for the same row.

### ⛔ F159 — a signature that does not verify must not hide one that does

The rule: every verification by a named signer is true when **any** signature carried in the
envelope with that target and that signer verifies. The defect it closes is a lookup that takes
the first signature it finds and verifies only that one — and the envelope's carried entities
are outside the signed root, so anyone who can add to them plants one that is found first and an
honest request is **refused**.

**The amendment names four sites. This implementation had seven.** The four are the chain's
links and roots and the writer check; the three extra are **the request's own signature**,
**the session proof's**, and the multi-signature withdrawal counter.

⚠ **And the severity did not travel with the finding.** The reference implementation reported it
as intermittent — *"about half the time"* — because that language iterates maps in a randomized
order. This implementation preserves the order the bytes arrived in, which is the encoding's own
key order, so an attacker who grinds one entity until its hash sorts low enough wins **every
time**, for a few hundred hashes. **An estimate of how exploitable something is travels worse
than the defect does.**

The fix is a type rather than a convention: the injected locator returns a **list**, so no call
site can commit to a candidate.

### `plain` — the second channel binding, and what an unprotected one is for

`plain` carries the session with **no channel protection**: a fresh binding value and whole
messages, nothing else. It cost three methods and a per-byte opening discriminator, and nothing
above the transport layer changed — which is the point. **A session that completes over `plain`
is a session none of whose properties were resting on the channel.**

⭐ **It paid for itself before it ran.** The session proof's F159 site is unreachable over the
encrypted binding, because the channel keeps a path attacker out of the carried entities
entirely. Over `plain` it is reachable, and one planted signature ends the handshake at **both**
ends. **Build the unprotected binding before trusting the object-level protections, not after.**

⭐ **And its first connection found two constants that had always been correct.** Both ends'
proofs name the binding they ran on; two sites defaulted that name instead of threading it, so
the first `plain` dial refused the counterpart's honest proof and then sent an honest-looking
proof asserting a binding it was not running. **Neither is reachable with one binding, by
construction** — a constant is indistinguishable from a correct value until a second value
exists.

The third registered binding, `tls13`, is **not** built: its specification makes the TLS
exporter *the* binding value and requires each end to **verify** the negotiated key-exchange
group after the handshake, and this language's standard library exposes neither — while the
TLS library underneath has both. The specification forecloses deriving the value another way, so
the honest state is absence rather than a locally-invented value, and the measurement is a test
that fails the day the gap closes.

### The rest of the revision

- **Member types is the first step, typed to the depth the revision states** — and a mistyped
  member was not a wrong code here but a **dropped request**: it raised inside the dispatch task
  and nothing was written back, which breaches the obligation to answer every admitted
  in-flight request. Three inputs did it. ⚠ And **typing *more* members is not safer**: two
  extension-defined members were in the core table, which moves a refusal ahead of the
  signature where the code becomes a function of which extensions a peer runs.
- **Resource admission is exactly the three stated causes**, over both of its members, and it
  moved **before** handler resolution. This implementation ran the whole path validator there,
  so legitimate patterns were refused — the same over-refusal the reference implementation had,
  arrived at independently, which says it is what a careful reader of the section writes.
- **The receive boundary is judged cause by cause rather than entity by entity.** It was
  per-entity, so the code a frame received depended on map order — and at this seat map order is
  the **sender's**.
- **A response that fails the boundary is discarded, never answered.** The coded refusal written
  for a bad response was read by the counterpart as the answer to its next request, so one
  wrongly-answered frame desynchronized every request after it.
- **A connect operation carries none of the five authoring members**, refused after the
  unimplemented-operation and wrong-state answers, and is **sent** bare from every path — the
  general execute path, not only the keepalive, which is where the reference implementation
  found its own.
- **A compiled handler that declares a grant scope and has no grant is refused**, and the rule
  found what it exists to find on its first run: a handler's scope was declared in two places,
  the declarations had drifted, and two handlers had been running with none of the authority
  their own manifests asked for.

**`make test`: `5685 passed, 78 skipped`, 0 failures.** Three of the skips are new and are
conformance rows that read a vector file from a sibling repository, which the container cannot
see.

## Carried-request DRAFT 6 and DRAFT 7 are built, the gate is green, and three defects were ours (2026-10-16)

**Four commits**, in the order the cohort asked for: the **encoder** first, because it was an
interop stop; then **DRAFT 6 + DRAFT 7 whole**; then the defect the cohort gate found; then the
one a sibling implementation's review found. *(This file publishes, so it cites no internal
commit — [ADR-0012] Am. 1: public history is authored fresh at the release boundary, so a `dev`
sha resolves to nothing for a public reader. The shas are on the internal trackers.)*

**The cohort gate: `1768 · 1753 P · 14 W · 0 F · 1 S @ core-go `3c97d6a``**, passes 1, 1b, 2,
3 and 4 all exit 0 — **seven of eleven ran** (5 is a Go-only flag, 6 is `plain`, 8 is `tls13`;
none built here). All three of go's new rows PASS, including
`session_broken_copy_refusal_names_the_copy`, which is F120 itself — the finding the whole
DRAFT 6 name exists for. PASS 7 is exit 1 on the **six go already attributed to us**: five
route/relay rows and `odr3`'s S-10 binding, pre-existing and the next work here.

⭐ **go's harness fix is confirmed.** `validate-complete.sh` keyed `--temporary-plaintext` on
the target's **language**, so a session-only py peer could not be measured at all and last
round's number came from a `/tmp` copy with one line changed. At `3c97d6a` the flag is gone.
**This round's number is go's to produce, unmodified** — the first time that has been true
since the session landed.

### What the drafts changed here

- **`request` names the ENVELOPE, not the root.** SHA-256 over the ECF array
  `[root.content_hash, k1, k2, …]`, keys in ECF §1.3 (length-first) order, issued by the
  admission boundary and nowhere else — and **only** after the frame established: canonical
  whole-frame, the root is an entity, every hash binds. Short of that a refusal carries no
  `request` at all. **Three readings this peer had shipped are withdrawn** — F112, F114's
  id-only match, and F117 — because `request` over the root alone does not cover `included`,
  so a copy of a request with its author's signature altered carried the honest request's name
  and its refusal ended the honest request's wait (F120).
- **The frame's wrapper is closed.** `root` and, only with entries, `included`; each entity map
  directly in it holds `type`, `data`, `content_hash`. Keys match on their encoded bytes.
  Scoped to the frame's own wrapper — **an envelope inside `data` stays open** (§2.10), which
  is `ext/inbox`'s whole mechanism and the one thing the check must not break.
- ⭐ **go's known-answer vector for the name reproduces here, first run**, from entities hashed
  locally rather than from go's published intermediates. With keystone's K-29-2 that is three
  independent constructions, which is what turns it from go's value into the cohort's.

⛔ **Three defects of our own, and each was found by a different instrument.**

| # | defect | what found it |
|---|---|---|
| D-1 | **arch's F119 was LIVE: a root with NO `content_hash` was admitted and RUN.** The hash check read `if root.get("content_hash")`, so the conditional read as caution and *was* the fail-open — an unhashable root cannot be signature-verified against anything | building DRAFT 6 §3's code ladder |
| D-2 | **§4.11 arm (f) was driven for one cause of five.** `HashValidationError` is not a `FramingError` and never got 0.8.2.25's `(status, code, stream_synchronized)` triple, so the serve loop read a default **False** and **closed the connection** after emitting arm (d)'s coded frame | **go's gate**, whose new row pipelines frames behind the refusal. Our suite was 5,540 green |
| D-3 | **an `included` KEY under a format we do not run answered `hash_mismatch`**, where DRAFT 6 §3 says *"a `content_hash` **or key**"* → `unsupported_content_hash_format` | **rust's packet**, which drove the whole table at its own seat rather than porting go's fix list |

⚠ **And the gate's first run was 3 F that were ONE defect.** D-2 killed the session; the two
rows after it on the same connection reported *"connection reset by peer"* and *"write: broken
pipe"*. **Read the first failure in each category before counting** — our own standing rule,
earning its keep again.

⭐ **THREE SEATS, THREE DIFFERENT WRONG ANSWERS ON ONE CODE TABLE, AND NO SEAT'S FIX LIST
PREDICTED ANOTHER'S.** go read a non-minimal format varint as a one-byte code; rust flattened
an unsupported format into `invalid_request` at the entity; py answered `hash_mismatch` on the
key. Each of us had a different member right. **The table is the unit of work, not the diff** —
and go's row cannot see our member, because it varies the root's `content_hash` and nothing
varies a key's format.

### py moved from §1.8 mechanism (b) to mechanism (a), and DRAFT 6 forced it

The name is over *every* `included` key and is issued *"only when every listed hash binds"*.
A peer that **discards** the keys — mechanism (b), which 0.8.2.26 blesses in terms — cannot
discharge that: naming over unchecked keys is the forgery §12c closes, and naming over each
entity's own `content_hash` makes the name not a function of the bytes received. **So the wire
format votes a mechanism the spec says a conformance artifact MUST NOT vote.** `SA-PY-95`.

Two things are now wire-observable differently, and both were routed: a **referenced**
mis-keyed entry was `401 authentication_failed` by a resolution miss and is now `400
hash_mismatch` by detection (core §2908 says a check set MUST accept either); an
**unreferenced** one was ignored and is now refused — **which settles `SA-PY-71`**, go's
`preadmission_miskeyed_included_refused` having been a coin here for three rounds precisely
because 0.8.2.26 forbids asserting a refusal on that input.

⚠ **The (b)-shaped defense is kept and still driven**, with the boundary bypassed, in
`test_resolution_integrity_k1.py`. Deleting a row because a second mechanism now catches its
attack first is how a defense becomes load-bearing with nothing watching it.

### Filed, and one of them twice over

- **`SA-PY-95`** 🔴 — mechanism (b) is unimplementable under DRAFT 6; ask arch to withdraw it
  in §1.8 item 1 itself, and to re-scope the check-set prohibition that has no constituency
  left.
- **`SA-PY-96`** 🔴 — §12d's answer to the open-typing objection is **right** and we built it;
  what its table does not price is that the check runs **before establishment**, so the wrapper
  can never be extended and a future field's failure mode at an unupgraded peer is an
  unnameable `400`, i.e. a timeout with no code anywhere. ⭐ **`entity-core-rust` reached the
  same conclusion independently** from the same text, neither seat having read the other, and
  stated the mechanism more sharply: the new field enters the **name**, so *emit first, enforce
  second* — the pattern this very proposal relies on for §3a, K-1 and K-2 — is unavailable for
  the wrapper. Our filing adds a **fifth alternative** the rejection lists do not contain: put
  the unmodelled wrapper keys in the name, which keeps F120 and F121 closed *and* keeps
  MUST-ignore at the wrapper.
- **F122 confirmed at a reference implementation** — arch's stated reason for the
  empty-`included` rule is false for a whole class (`renew`, `ping`, an unauthored read), and
  this seat is the third witness after keystone's two spike peers. The rule is right; only its
  *because* needed replacing. We support go's Q-4 and Q-5.

### The ratchet

- **`tests/unit/test_every_refusal_declares_its_stream_disposition.py`** is new and is the
  structural half of D-2: it reads the class hierarchy and requires every refusal type to
  declare its `(status, code, stream_synchronized)`, so a sixth cause fails before anyone has
  to invent a frame that drives it. The behavioural half — the arm-(f) row — is parametrized
  over all five causes.
- **`tests/wire_frames.py`** is new. Every probe that drove the decode boundary built its frame
  as a literal, and **all of them wrote `included: {}` and an unhashed root** — so each was
  scoring the fixture. go fixed the identical literal in their own probe the same week.
- **The send side runs the same closed-wrapper predicate the receive side does**, because a bad
  wrapper is refused with no name and therefore presents as a timeout at the far end. It caught
  `Entity.to_dict`'s top-level **`uri`** — a key §1.1's three-member grammar does not have,
  reachable from ordinary local construction.
- Three memory entries in `TESTING-FIXTURES-AND-MUTATION.md` and three in
  `FILING-AND-ARGUING-UPSTREAM.md`; `INDEX.md` re-measured at **218**.

### Open after this round

- **`odr3`'s S-10 binding** — go's `-15-i` §4: this peer files a stranger's signature at the
  **destination's** slot where a signature binds only at its signer's. A **security** defect,
  and the first work next session.
- **The five PASS 7 route/relay rows** — ours, bisected, after `odr3`.
- **`registry/revoke-request` declares and sends `issued_at`** where `EXTENSION-REGISTRY`'s
  replay-defense section omits it. go is right and it is ours.
- **Two `connect.py` sites leave `request_id` to *"the caller"*** and neither go nor we have
  traced those callers.
- **`plain` is unbuilt** and is a MAY; a day's work, and it would make three bindings carry one
  set of layer A and S checks.
- **`SA-PY-95` and `SA-PY-96` are open upstream.** The remaining 14 census warns are unchanged.

## All three post-session drafts are built, and the round's own measurements found six defects (2026-10-15)

**Five commits**, in the order the cohort gave: **C-10** (`minted_under`), **K-1 + K-2 as one
change** (the session proof covers its channel and its declarations), **carried-request DRAFT 3**
(a request carried by another is verified on its own; every response signed), then **F117** and
the type-census corrections. `SA-PY-92` is ruled and built with them.

**The cohort gate: `1766 · 1750 P · 14 W · 1 F · 1 S @ core-go `e5b31c4``**, passes 1, 1b, 2, 3
and 4 — seven of ten ran (`plain`, `tls13` and a Go-only flag are the three that did not).
⭐ **The one `F` is go's `session_undecoded_root_refused_with_request_id`, red because this peer
is AHEAD of the oracle**: arch withdrew the reading that row asserts, as F117, and arch has
already asked go to cut the row. Reverting to make the number green was the one move not
available.

**What the three drafts changed here, in one line each:**

- **§4.2a replaced — `401 not_session_author` is retired.** A session carries frames, and an
  authored EXECUTE is verified on its own signature, `audience` and capability chain *whoever
  sent it*. What bounds the replay instead is `expires_at`, signed by the author, and **no
  receiver stores anything**.
- **§5.2's order placed whole** — structure, signature, **the author's deadline**, then chain,
  scope, validity, revocation, and the **`once` step last**. This peer does not offer `once` and
  refuses it `501 once_unsupported`, which §6 Q-5 makes the floor.
- **§3a — every response is signed and names its request**, applied at the one seam every
  response passes through, with a gate that nothing bypasses it.
- **C-10** — S-15 rule 3's link is `minted_under`; `parent` keeps §5.5's meaning alone, and a
  presented capability carrying `minted_under` is refused at **every link** of its chain.
- **K-1, K-2** — the proof names its binding and covers its declarations, closing the third of
  the three guarantees that had been resting on the channel.

⛔ **Six defects of our own, and the three instruments that found them were all different.**

| # | defect | what found it |
|---|---|---|
| D-1 | **four refusals written around the response-signing seam** — the HTTP path's two, the TCP pre-establishment `else` arm, and `_handle_connect`'s no-grant `403`. Three are on paths no cohort probe drives | go's own report of **five** of the same, and a sweep for the shape |
| D-2 | §5.2 step 4 applied to `verify_request_integrity`'s **result**, which inverts the order (`capability_denied` ahead of `request_expired`) | our own ordering row, before it left the seat |
| D-3 | the HTTP serving path claimed the `ecs` binding by **default**, exempting every POSTed request from `expires_at` | reading the default against *"a POST is not a channel"* |
| D-4 | **four published types disagreed with the wire**, two of them for the whole 0.8.3 line (`hello` declared the retired `nonce` plus `compression`/`encryption` and omitted `skew_ms`) | go's §12.3 census, the only instrument that can see it |
| D-5 | `bounds.chain_depth` and `peer/status.failing_since` written and **undeclared** | the same census, plus rust's list of twelve |
| D-6 | `Execute` was **writing `stream`**, which no seat declares anywhere | **our own new gate, on its first run** — and it is the member the census cannot see, because the census compares two *declarations* |

⭐ **The class behind D-4/D-5/D-6 now has an enforcement point.** `AGENTS.md`'s rule is that an
entry which could become a check should become one:
`tests/unit/test_a_published_type_matches_the_wire.py` reads the **writer** and requires every
field it sets to be declared. `entity-core-rust` named the cause on the same day — go's
descriptors come from reflection over its wire structs and move with the wire by construction;
ours are hand-written and do not — and building them *from* the writers is the structural fix,
still owed.

⚠ **And two of our own tests were pinning the drift.** `test_connect_hello_fields` *asserted*
the three fields the wire does not have; `test_type_registered_with_3_13_fields` was a whole-set
equality and still missed `failing_since`, because it was written from the spec delta rather than
from the code that writes the entity. **An equality against a spec list is not an equality
against the writer.**

### PASS 7 is new, and it was bisected rather than reported

go added a multi-peer pass; its first run against py showed 7 failures. At the tip **before**
this round there were **9** — so the round **closed two**, and the two are the delegated-controller
rows go attributed to §4.2a. `odr2`/`odr3` cannot pass against a python or rust A because
`peer-manager` resolves `--inbox-relay-registry` to a peer-id field that is the literal string
`(connect to discover)` for every non-go peer. **The five that are ours are pre-existing and are
the next work**: `srcr2_3hop_a_to_d` and `route3`/`4`/`6`/`7` — a route-table resolver that does
not select, not a surface that does not exist.

### Open after this round

- **The five PASS 7 route/relay rows above** — ours, bisected, first.
- **`plain`** is unbuilt and is a MAY; it is a day's work and would make three bindings carry
  one set of layer A and S checks.
- **`SA-PY-94`** is open upstream (§3's *"longest lifetime a peer accepts"* has a field for a
  `once` request and none for any other). **`SA-PY-93`** went out **superseded** — F117 ruled the
  opposite direction to the remedy it proposed.
- **Live `http` is still refused by citation** (C-16). The sibling now says what a POSTed request
  *is* — a carried request — so the refusal is liftable the moment the extension companion lands.
- **The remaining 14 census warns**: twelve extension-type rows carried on the arch tracker, plus
  `bisync_a_to_b` (go bisected it against their own tree; we have not re-bisected) and three
  watch/offline rows.

## The session is built, measured against the cohort gate, and it found five defects (2026-10-14)

**Three commits: the `ecs` channel, the session above it, and C-2 + §4.10 + what the first gate
run found.** The session is `0.8.3.26` §4 end to end — the Noise-based channel with ML-KEM-768
(`kyber-py`, pure Python, chosen under this seat's own dependency rules), layer S's transport
messages and close, layer A's session proof with K-1's `channel`, §4.2a's authorship rule,
`audience`, and the nonce and its two codes **deleted**.

**This round added C-2 and the pre-authentication bounds:**

- **C-2** — `system/connection/{peer_id}/{session}` lives as long as its session: written at
  establishment, **removed** at close or failure, and swept at boot because *"a crash is a
  failure no close runs for."* `status` has no `"closed"` value and the writer raises on one;
  `system/peer/status.connection` names the **live** session and is absent when none is.
- **§4.10 (e), (f), (h)** — each finite and declared, each closing with no byte. (e) evicts the
  **oldest** unauthenticated session, which is the arm an attacker cannot steer; (f) is a task
  rather than a read timeout, because a caller sending a byte every nine seconds defeats a
  per-read one; (h) has both limbs and **`connect:renew` counts against it** (`429
  rate_limited`), which this repo had recorded as *"unbuilt, the line to come back to."*
- **`--session`**, on by default, with `--no-session` **refusing** rather than serving
  plaintext: §4.4's configuration-only outlet is deleted, so there is no plaintext path to flag.

⛔ **THE FIRST SESSION GATE RUN WAS `494 F` OF 1,717, AND THE CAUSE WAS ONE LINE OF OURS.**
`SessionStream.write` put each call's bytes in **one** `DATA` message and had the binding refuse
anything larger — so the first response over 65,518 bytes (a chunked `local/files` write, 66,285
bytes) raised inside the handler task and killed the session; ~450 of the failures were cascades
on checks that never ran. §4.0 settles it — a `DATA` body is *"bytes of the §1.6 frame
stream"* — and **nothing in the channel proposal says a frame may span messages**, which is now
`CH-PY-4` in our review.

**Five defects, all at one seam: our own writer's behaviour under a counterparty's load.**

| # | defect | the rule |
|---|---|---|
| D-1 | a frame could not span `DATA` messages | §4.0 *Transport messages* |
| D-2 | a refused `authenticate` was answered and the session **stayed open** | §4.2 *"drains and closes"* |
| D-3 | `send_close` had **no caller** — every session we ended was a truncation | §4.0 *Close* (3)/(4) |
| D-4 | `audience` was emitted and its absence checked; the **value was never compared** | §3.2, §6.5's address gate |
| D-5 | (e)'s own bookkeeping leaked, so the bound evicted **live** sessions | §4.10 (e) |

⚠ **And one of go's rows was green here for the wrong reason.**
`session_refused_authenticate_ends_session` passed while its seven siblings failed, because the
frame it pipelines behind the refusal happens to hit a different close path. **A green row whose
green comes from another rule is not evidence** — the siblings are the only reason this was
visible.

⭐ **Two of our own integration rows asserted behaviour §4.2 forbids** — a second `authenticate`
retried *on the refused session* — left over from `0.8.3.14`'s retirement of the nonce
consumption rule. Both rewritten to retry on a fresh channel, which also corrects what bounds
the attempts: not (f)/(g), which a new channel resets, but **(h)**.

**Three census items the gate read off the tree**, each a claim about the wire that nothing
local checks against the code that writes it: the published `connect/authenticate` type still
declared `nonce` and omitted the required `protocols`/`timestamp`; `connect/session-proof` was
**published nowhere**, so the entity the handshake's authentication rests on resolved `404`; and
`renew` was built but **not advertised** in the connect manifest, which is the only way a peer
can discover it. Plus §6.2's lifetime cap: *"a mint under a live entry (`request`, **the
handshake**, `renew`)"* had the rule at `request` alone, so an entry whose authority died in
three minutes minted a one-hour handshake token.

**THE NUMBER.** `validate-complete.sh python`, go's check set at its **2026-10-14** tip (the
exact commit is in `docs/status/TRACKER-entity-core-go.md`, which does not publish — see *Next*
item 9 for why this file names a date and not a sha), ports `POLL_PORT=18451 PI_PORT=18401`:

| | |
|---|---|
| pass 1, all surfaces, SHA-256 | **`1741 · 1721 P · 18 W · 1 F · 1 S`** |
| pass 1b, core profile | **`853 · 725 P · 14 W · 0 F`, exit 0** |
| passes 2, 3, 4 | **exit 0** |
| passes ran | **5 of nine** — 5 and 6 are go-only/not-run-for-py, and **0/0b report NOT RUN** because the harness was run from a copy with no sibling spec trees beside it |
| the one F | `missing_grant_fail_closed` — a **documented conflict**, `SA-PY-92`: the entity-native proposal §7.1 says an absent handler grant is fatal, B-2/F107 + §6.8 say it is an empty authority, and the two describe one observable. Filed, not patched |

⛔ **And the harness cannot measure a session-only py peer at all.**
`validate-complete.sh` keys `--temporary-plaintext` on the target's **language**
(`if [ "$TYPE" != "go" ]`), so an encrypted-only peer is driven in plaintext: unmodified, the
run is `35 total, FAIL`. The number above comes from a `/tmp` copy with that one line changed
and `ENTITY_PYTHON_DIR` pointed here — go's tree is read-only to us and untouched. **The
citable number is go's to produce**, which is why our packet reports a tip rather than a score.

**Canonical gate `make test`: `5435 passed, 75 skipped`, exit 0.** Bare suite `5454 passed, 56
skipped`. Ruff **722**, delta **−11**. Two packets out: `ROUTING-2026-10-14-a` (the build and
the gate) and `-10-14-b` (channel DRAFT 2 reviewed — six findings, and rust's `CH-R6` answered:
we refuse an oversize declaration **before** the payload read, pinned since 0.8.2.25).

## Revisions 11-14 of the post-`0.8.3.25` proposal are built (2026-10-12)

The cohort gate — the Go implementation's `validate-complete.sh`, driving this peer from an
independent implementation at its revision-14 check set — is **`1739 · 1720 P · 18 W · 0 F ·
1 S`, exit 0**, with 7 of its nine passes running against a Python peer (two are Go-only: the
capability-token scope pass and the encrypted-session pass, which waits on the session work).
Re-run under SHA-384 the same 1739 checks give `2 F` — two long-standing peer-issued-registry
rows, unchanged by this round — and the core-profile pass is `0 F` on both hash formats.

**This round was mostly deletion: 8,780 lines removed.** The proposal withdrew four
mechanisms this repo had built and measured green:

- **the conformance-handler restriction** (revision 11) — all three implementations built
  go's reading (c) plus a mint-side clause on 2026-10-10, and the proposal deleted the whole
  rule the next morning: *"a token grants what it grants."* `system/validate/clock` and the
  discovery-dial seam went with it; `Peer.discovery_dial` stays as an implementation API.
- **S-9, peer-key revocation** (revision 12) — three retention tiers, a bounded key cache, an
  authority-promotion hook, a party-configuration registry and `peer_revoked` at three
  surfaces. *"A stolen identity key is that identity"*: what it holds beyond a fresh identity
  is what policy entries and tokens grant it, so the operator withdraws the entry and revokes
  the tokens.
- **S-7 case (b)**, withdrawals, the held group, the multi-granter `audience`, the clock
  machinery, and the grow-only reservation over the revocation stores — the last reversed
  outright: write authority over `system/capability/revocations/` is now *stated* to be
  authority to restore what was revoked.
- **the marker's `expires_at`** (revision 13).

**What was added is S-15: no handler receives a scope it did not declare.** §6.2's default
self-grant — any handler, any operation, the whole local store — is deleted, and a handler
that declares nothing gets an empty grant whose serve bound admits nothing. A mint made
*because a caller asked* (`register`, `configure`) is now bounded by that caller's presented
capability in scope, in time, and in revocation: it records the capability as `parent`, and
dispatch refuses the handler once that authority is revoked or expired.

Deleting the default took **174 integration rows** down while the unit suite stayed green,
which is the shape of the finding: the default had been standing in for three different
things — sub-dispatch authority, the serve bound of every handler with no declared ceiling,
and one handler presenting its own grant as a caller capability. What each built-in declares
now lives in one table, `entity_core.capability.builtin_scopes`, with the reason beside each
entry.

Two findings went upstream: `SA-PY-89` (S-15 exempts *"the peer's own acts"* but names no
discriminator an implementation can test) and `SA-PY-90` (with no default, every handler that
declares nothing mints a byte-identical grant, and a revocation marker is keyed by hash).


## Where we left off

> **py built ALL of revision 10, and the cohort gate is green on SHA-256 (2026-10-10).** The
> proposal is `entity-core-protocol` `dev` @ `111a05e`; arch's ruling is
> `ROUTING-2026-10-09-c`, relayed as go's `ROUTING-2026-10-09-f` with go's own baseline.
> Commits `360e796` (the revision) and `4a4cff2` (the hole rust found in it), both pushed.
>
> **THE CITABLE NUMBER.** `../entity-core-go/scripts/validate-complete.sh python`, check set at
> core-go `dev` @ `5bd856f`, ports `POLL_PORT=18451 PI_PORT=18401`:
>
> | | |
> |---|---|
> | pass 1, SHA-256 | **`1754 · 1736 P · 17 W · 0 F · 1 S`**, exit **0** |
> | passes | 0, 0b, 1, 1b, 2, 3, 4 ran and exited 0 — **seven of nine**; 5 and 6 are go-only |
> | SHA-384 | **2 F**, the same two `peer_issued` registry-resolve rows, bisected pre-existing last round and untouched by this one. Revision 10's three rows pass on **both** formats |
> | the one skip | the declared §3.3 total-handler row (0.8.2.8) — this peer registers a catch-all, so the 404 row is unconstructible |
> | the three rev-10 rows | `revocation_case_a_unresolvable_404`, `revocation_unresolvable_404_then_presented_bound`, `handshake_token_lifetime_stranger_expires_named_is_the_entry_s` — all **PASS** |
> | the warning go flagged | `type_system_capability_revoke_result_match` is **closed** (17 W, down from 18) |
>
> ⚠ **Quote it as "seven of nine passes ran and exited 0", never as all nine.**
>
> **Canonical gate `make test`: `5465 passed, 58 skipped in 127.99s`, exit 0** (was 5442/58).
> Ruff delta **0**. ⛔ **`make check` is not green and never was** — `make lint` carries ~719
> pre-existing tree-wide findings; `AGENTS.md` called it *"the green gate"* for months and
> nothing could tell that failure from a real one. Corrected there.
>
> **What landed, item by item.**
>
> * ⭐ **A-32 — our own `SA-PY-82`, upheld as a defect with the remedy REFUSED.** The bounded
>   marker cache is gone: `MarkerCache`, `Peer.promote_cached_marker`, the cache read in
>   `is_revoked`, the mint's cache consult and `HandlerContext.marker_cache` are deleted. An
>   unresolvable case-(a) revoke is **`404 target_unresolved`** and stores nothing;
>   `revoke-result` loses `cached` and **requires** `path` and `record`.
>   ⛔ **Our promotion fix was half a fix and our own row could not see it**: it drove
>   *revoke → use → flood* and the attack is *revoke → flood → use*. The lesson is in
>   `docs/agents/memory/TESTING-FIXTURES-AND-MUTATION.md` and the deeper one — *ask the
>   deletion question out loud* — in `FILING-AND-ARGUING-UPSTREAM.md`. **Twice now a mechanism
>   we patched has been deleted instead** (the quota, then this).
> * **S-7's expiry is SCOPED (arch's own finding against revision 9).** A key no policy entry
>   names gets the peer's declared lifetime; a key an exact-match entry names gets that
>   entry's existing `ttl_ms`, and **none when the entry sets none**; a `default`-only key gets
>   the lesser of `default`'s and ours. One function, `handshake_lifetime_ms`, read at the
>   handshake, at renewal and at the §6.5 (b) reciprocal mint — *"the reciprocal mint is a
>   handshake mint."* ⚠ **It is a lookup by key and deliberately not a read of the assembled
>   grants**, because `_get_grants_for_peer` short-circuits on `debug_mode` before it consults
>   policy. Plus reuse guard 0: a held token is reusable only while its lifetime still agrees
>   with policy.
> * **S-6 `connect:renew` exists (A-37, our `SA-PY-84`).** Established sessions only, needing
>   neither author nor capability, minting fresh from current policy every time; `401
>   peer_revoked` from a revoked key. The `409` before establishment needed **no new branch** —
>   adding `renew` to `IMPLEMENTED_CONNECT_OPERATIONS` is its whole state handling, which is
>   the payoff of the two-inventories finding from 0.8.2.4.
> * **A-33 — the private copy of *chosen* is deleted.** `chain_root_named_by_configuration` is
>   gone; a seam call is admitted only when the chain's **root** holds a grant entry whose
>   handler include sits under `system/validate/`. go's reading (c), built to match while arch
>   rules its ask A-R10-1.
> * **A-41 — a granter that does not derive now refuses** instead of falling back to this
>   peer's frame. ⛔ **And this one is ours twice over**: py told rust to *"add **capability**
>   to the noun list"* (`-08-b` GO-1), rust grepped its tree, found both its framing sites
>   fail-open and fixed them (`-10-09-a` §3) — and **we never grepped ours**, so the same shape
>   sat here until arch ruled it. The lesson is in
>   `docs/agents/memory/FILING-AND-ARGUING-UPSTREAM.md`: *a finding you route outward is a
>   finding about your own tree until you have grepped for it*, and the noun **you** added is
>   the one nobody has checked anywhere.
> * ⛔ **AND READING (c) AS STATED IS OPEN — rust found it before we had pushed it anywhere a
>   probe could see** (its `ROUTING-2026-10-10-a` §3, live at go at `5bd856f`).
>   `capability:request` mints a **root** from the caller's own requested grants, and on an
>   open-access peer `system/validate/clock` is a valid attenuation of `*` — so a stranger
>   asks the peer to mint it a seam-naming root and the dispatch check admits it. Closed at
>   `4a4cff2` with rust's own remedy, verbatim: **a root this peer mints names a seam only for
>   a key an exact-match policy entry names.** Mutation-checked, and the mutation shows the
>   hole was real here. **Three seats have now independently found that (c) needs a sentence
>   the text does not have, and all three built the same one.**
> * **A-23, A-28, A-34, A-35 were already built or already held**; A-28 landed in go's C-1
>   wording, which is the behaviour we built against go's own stated advice last round and
>   routed as a contradiction. **The ruling is the behaviour.**
>
> ⛔ **TWO THINGS THE SEAM RULING NEEDS THAT ITS TEXT DOES NOT MENTION, AND BOTH BIT US.**
> §7 as revision 10 leaves it is evaluated against the **token**, so:
> 1. **an open-access shortcut must stop SHADOWING the operator's exact-match entry** —
>    `debug_mode`/`admin_peer_ids` returned `default_grants` *instead of* the policy table, so
>    the operator's seam-naming entry never reached the token and the rule refused the very
>    caller the operator named, on the one posture the gate uses (`--debug`);
> 2. **an `operations: ["*"]` claim must survive the advertisement filter** — ours advertises
>    each handler's *declared* operations and dropped it, while go advertises `*` and keeps it.
>    The cohort's own harness writes `*`. Filed as `SA-PY-87`: a **live two-implementation
>    divergence that revision 10 made observable**, closed here by the same carve-out this
>    module already has for the handlers axis.
>
> Both are silent failures: the symptom is a `403` at a caller the operator named, with
> nothing saying the grant was dropped two layers earlier. `SA-PY-86` files them with the
> reading ask.
>
> **Filed this round:** `SA-PY-86` (the seam rule's missing mechanism + its two hidden costs),
> `SA-PY-87` (the advertisement divergence), `SA-PY-88` (A-41's own example is not drivable
> from the wire — the chain walk needs the entity it withholds, so a check-set row for it
> would pass against a peer with the defect).
>
> **Answered for the record:** go's §5.3 — **py's floor does not cover `revoke`** (it is
> `system/tree:get` on `system/type/*` + `system/handler/*`, plus `system/capability:request`).
> Pinned by a test. The caveat worth having: it is the **floor** that grants none, and a peer
> started `--debug` hands every connected identity `*`.
>
> **Not done, and named:** §4.10(h)'s handshake-rate bound is unbuilt here (S-1's
> pre-authentication half), so *"`connect:renew` counts against it too"* has nothing to count
> against yet. py **keeps** its S-9 key-revocation cache, which revision 10 leaves a MAY — go
> intends to remove its own next build and asked arch to delete S-9's note; we hold until that
> lands, and flagged the interaction (go's `peer_revocation_carried_by_another_refuses_
> authenticate` drives a floor-only key, so removing the cache puts the weight on the chain
> tier catching it).

## Where we left off before that (2026-10-09)

> **py built revision 9 (and revision 8's three sound items) on top of revisions 6 and 7, and
> the cohort gate is green (2026-10-09).** The proposal is `entity-core-protocol` `dev` @
> `18997ef`; arch's ruling is `ROUTING-2026-10-09-a`, relayed as go's `ROUTING-2026-10-09-b`.
>
> **THE CITABLE NUMBER.** `../entity-core-go/scripts/validate-complete.sh python`, check set at
> core-go `dev` @ `818aa6f`, ports `POLL_PORT=18451 PI_PORT=18401`:
>
> | | |
> |---|---|
> | pass 1, SHA-256 | **`1753 · 1735 P · 17 W · 0 F · 1 S`** |
> | `REAL_EXIT` | **0** |
> | passes | 0, 0b, 1, 1b, 2, 3, 4 ran and exited 0 — **seven of nine**; 5 and 6 are go-only |
> | SHA-384 | **2 F**, both `peer_issued` registry-resolve rows, **bisected** against `7e0edf9` with `ENTITY_PYTHON_DIR` — the same two rows fail there with the same message, so they are pre-existing and not revision 9's. The baseline's own total is **not citable**: the run reports `PARTIAL — 1 surface UNEXERCISED` |
> | the one skip | the declared §3.3 total-handler row (0.8.2.8) — this peer registers a catch-all, so the 404 row is unconstructible |
>
> ⚠ **Quote it as "seven of nine passes ran and exited 0", never as all nine.**
>
> ⛔ **And `make build` before a validator run is NOT what makes it measure current code** —
> that sentence sat here for two rounds and is false. `peer-manager` builds the image itself
> from `../entity-core-py`, reusing `:src-<HEAD>` on a clean tree and forcing `--no-cache` on a
> dirty one, which is go's own staleness control. The cost of believing otherwise was a bisect
> that measured the wrong commit and produced the expected answer:
> `docs/agents/memory/PEERS-PORTS-AND-THE-VALIDATOR.md`. **A baseline is not a baseline until
> it fails something the new code passes.**
>
> **All 12 of go's reds are closed, plus the py-only one.** Canonical gate `make test` **5442 passed, 58 skipped in 133.95s**; a local `uv run
> pytest` is `5449 passed, 51 skipped` because seven interop rows find a peer on this host that
> the container cannot reach. Ruff delta −1.
>
> ⭐ **THE SHA-384 GATE WENT FROM 45 FAILURES TO 2, AND THE CAUSE WAS ONE MISSING PIN.**
> §4.5a 1a pins a `system/peer`'s hash to the floor unconditionally; `create_peer_entity`
> pinned it and **every other construction route did not**, so on a SHA-384 home
> `Entity.from_dict({"type": "system/peer", …})` produced a 49-byte hash for an entity the
> spec fixes at 33 — which is how a carried identity gets keyed in the index a peer revocation
> is looked up in, and how a withdrawal's `{signer}` segment is computed. go called it without
> reading this tree; arch withdrew revision 8's rule about it as **its own error** (F-1),
> because the landed text already decided the question. **The rule was never the problem.**
> The pin now lives in `Entity.__post_init__`.
>
> **What landed.** The quota, `charged_to`, the chosen set and every rule conditioned on them
> are **gone** — `capability/durable_write.py` deleted, `capability/record_lifetime.py` in its
> place. Record lifetime (S-7) with the cached arm and `revoke-result`; expiring handshake and
> reciprocal mints stamped by `F` with three reuse guards and a collision step (go's T-1, T-2);
> S-9's three tiers with a party-config registration seam `ext/role` uses (go's R9-9) and a key
> with a bound statement counted as authority (go's unruled R9-1); carriage persisting nothing
> for every caller, with an operation binding the signatures it carries over what it binds
> (K-34); and rev 8's held-group type, required `revoked_by`, and leaf-grantee-before-resolution
> (our `SA-PY-81`, ruled in our favour).
>
> ⛔ **WE FOUND A FAIL-OPEN IN REVISION 9 ITSELF — `SA-PY-82`, AND IT IS CLOSED HERE.** S-7
> holds a revoke whose target *the revoker* cannot resolve in a **bounded LRU**. The holder's
> view is not the revoker's — a holder presents the whole chain — so a token is unresolvable at
> revoke time and usable at use time. A revoke is *"never refused for want of a budget"*, so
> any floor identity sends `declared_size` junk revokes, evicts the operator's record, and **the
> revoked authority is honoured again.** S-9's cache has a promotion sentence and S-7's has
> none; **that asymmetry was the whole tell.** A cached record is now bound the moment the walk
> resolves the link it names, with that chain's expiry.
>
> ⛔ **AND THE FIRST ARMED RUN WAS 57 F WHERE GO'S MEASUREMENT OF US SAID 12.** Both numbers
> are right: **a counterpart measures your last pushed tip, so the failures your own build
> creates are invisible to it** — and they are the ones you most need. 45 new, **three real
> defects**, 42 cascading: the dispatcher's `deliver_token`, the subscription handler's
> `has()`/`get()` pair and its chain walk, and `tree:diff`'s two snapshots — all four reading a
> **caller-supplied hash from the content store**, which carriage used to fill and no longer
> does. `HandlerContext.resolve_carried` is the one answer. **This is the mirror of the
> fail-open go found here last round, from the same sentence**: one rule, two directions, and
> only a cross-impl run found either.
>
> ⚠ **Read the first FAIL in each category before counting a validator result.** *"blocked:
> depends on"* is not a finding, and 57 looked like a catastrophe.
>
> **Four filings and one correction.** `SA-PY-82` 🔴 the floodable cache tier. `SA-PY-83`: the
> `revocation_never_refused_for_budget` row pins **1,100**, a value that has to exceed a §4.10
> bound S-0 just assigned to the operator. `SA-PY-84`: revision 9 makes S-7 depend on S-6 and
> §5's build order puts S-6 last — `connect:renew` is unbuilt here, so reconnection is the only
> remedy for an expired connection capability. `SA-PY-85`: S-0's literal test unseats three
> rules revision 9 itself keeps as MUST, which is the evidence for the operator's rewording. And
> one correction to go: stepping `created_at` **forward** on a revoked-hash collision can mint a
> **not-yet-valid** token; we step back.
>
> ⛔ **ONE LIVE TWO-READING DIVERGENCE, AND IT IS GO'S CODE AGAINST GO'S OWN ASK.** S-7's *"the
> local peer … has itself signed the root"*: go's peer accepts the signature from `included`
> (both `multisig.withdrawal_*` rev-4 rows pass there), and go's **R9-8 asks arch for the
> durable reading** — which is what we had, and why we were red. We matched go's behaviour and
> routed the contradiction. Finding it exposed an inconsistency of our own: we had already
> written the argument for the carried reading two modules over, for the same signature on the
> same root. The limbs are now split deliberately — **the group is durable-only; the peer's own
> signature is unforgeable, so the request counts.**
>
> `SA-PY-79`, `SA-PY-80` and `SA-PY-81` are all **ruled and closed**. `SA-PY-80`'s escalation is
> not narrowed but **deleted**: we proposed the two smallest edits that would close it, and go
> asked the question that actually closed it — *"is a quota the bound at all"*.

## Where we left off before that (2026-10-07)


> **py built step 1 of the post-`0.8.3.25` proposal under revision 5 — twenty validator rows
> closed, zero new (2026-10-07).** Nine commits, `efdcb8c`..`76f0eac`. Baseline `f298bb5`.
> Relayed to this seat as go's `-06-c`, `-06-g`, `-07-c` and `-07-f` (four packets, three
> dates, each amending the one before it); the proposal is `entity-core-protocol` `dev` @
> `012204d`, **revision 5**.
>
> **The citable number is a DELTA, not a gate.** Measured with go's `validate-peer -addr`,
> which labels itself PARTIAL (seven surfaces unexercised) — two py peers in the same armed
> posture (`--debug`, `-i cappy`) from two commits against one validator binary:
>
> | | baseline `f298bb5` | HEAD |
> |---|---|---|
> | overall | 1554 P · 29 W · **51 F** · 24 S | 1580 P · 23 W · **31 F** · 24 S |
> | `security` | 43 P · 12 F | **55 P · 0 F · 0 W · 0 S** |
> | `multisig` | 13 P · 1 W · 4 F | **18 P · 0 F** |
> | `authz` | 19 P · 1 F | **20 P · 0 F** |
> | `connectivity` | 44 P · 2 F | **46 P · 0 F** |
> | `type_system` | 429 P · 1 F | **435 P · 0 F** |
>
> **20 failures and 6 warnings closed, 0 new.** The remaining 31 F are 23 HISTORY and 8
> signaling, byte-identical at baseline and outside step 1's worklist. Local suite
> **5372 passed, 51 skipped**.
>
> **What landed:** S-7 (per-link revocation, markers as sole authority, the grow-only
> reservation at every write path, case (b), withdrawals, the root-grantee quota), S-8 (one
> validity predicate on `max(F, R)` with `capability_expired` / `capability_not_yet_valid`),
> S-9 (peer key revocation, open acceptance, retention by authority, the session-ending
> hook, `401`/`403 peer_revoked`), S-10 (verify before bind), S-11 (made checkable; this
> seat has no signing oracle), S-13 (both containers at both scopes), §5.5 M6's `audience`,
> Y-1/Y-2, R-1, V-1, C-1, K-10, and the step-4 `peer_id` fix.
>
> ⛔ **THE SESSION IS NOT BUILT, AND THERE IS A BLOCKER WORTH KNOWING BEFORE ANYONE PLANS IT.**
> S-1 defines **exactly one** mandatory suite — `Noise_NNhfs_25519+MLKEM768_ChaChaPoly_SHA256`
> — with no classical fallback, and **no ML-KEM-768 is reachable from this stack**:
> `cryptography` 46.0.3 exposes `dh, dsa, ec, ed25519, ed448, padding, rsa, x25519, x448` and
> no `mlkem`, while the OpenSSL 3.5.4 underneath it **does** implement it. So the primitive is
> in the process and not through the binding. After the fold a py peer that cannot reach it
> **cannot open a connection at all**. Routed as `PY-ARCH-74`; our intent is a clean-room
> pure-Python ML-KEM-768 from FIPS 203 (verifiable against FIPS 203's own KATs, which §5
> already names as the codec layer's known-answer tests), which is also the route that fits
> what this repo is for.
>
> ⭐ **THE HEADLINE IS THAT ONE CROSS-IMPL RUN FOUND FIVE THINGS A FULL LOCAL SUITE COULD NOT,
> AND EVERY ONE WAS A CORRECT PREDICATE WITH A PASSING UNIT TEST BESIDE IT.** Case (b)
> authorized at `verify_request` and refused by the next authorizer downstream; S-13's
> whitelist placed on a (parent, child) pair so a **leaf** carrying an unknown caveat was
> never read; `constraint_keys` dropped by the manifest decomposition so every built-in
> handler declared none; `audience` added to the verifier and not to the published type (the
> peer behaved correctly and **described itself** wrongly); and a refusal raised as an
> unmapped Python exception, delivered as `500 internal_error`. **A unit test of a predicate
> cannot see a second predicate downstream of it** — that is the shape of the question, not a
> gap in the tests, and it is why `AGENTS.md` makes the cohort validator the gate.
>
> ⭐ **And the most valuable thing in go's four packets was a grep, not a row.** `-06-g` §2.1:
> *"grep your role and identity revocation paths for an unbind with no marker write."*
> Deleting §5.1's path check turns an unbind-only revocation into a **silent no-op**, and this
> seat had **four** such flows. Three of our own tests asserted the old behaviour, so a reader
> without that sentence would have taken their green as confirmation.
>
> **Five filings**, three with a concrete one-field fix: `SA-PY-74` (make `audience` a
> `system/hash` — it is a peer-id while `signers` are hashes, so membership needs a key
> lookup `0.8.3.21` deleted the machinery for), `SA-PY-75` (S-13 does not reach nested
> `constraints` containers), `SA-PY-76` (§4.7's discovery-dial MUST is **vacuous** under the
> reading go built), `SA-PY-77` (`charged_to` on three types, so the root-grantee quota
> survives a restart), `SA-PY-78` (**a MUST two seats cannot build** — the pre-threshold
> withdrawal's group definition has no type and no home).
>
> **go's twelve readings are evaluated one by one** in our `ROUTING-2026-10-07-a` §2, because
> that is what the operator asked for: we concur on ten, think one makes a MUST vacuous, and
> think one (`renew` against §4.10(h)) should be built rather than left.

---

> **py built the post-`0.8.3.24` proposal (revision 1), and two of go's four reds were ONE
> encoding defect (2026-10-05).** Eight commits, `ae3746e`..`b7f8e89`. Baseline `0625978`.
> Relayed to this seat as go's `ROUTING-2026-10-05-e`; the proposal is
> `entity-core-protocol` `dev` @ `49c9055`, spec text unchanged at `0.8.3.24` / ECF 1.11.
>
> **The citable number is `1702 · 1685 P · 16 W · 0 F · 1 S @ core-go `0e258ce`` —
> `REAL_EXIT=0`, all eight `validate-complete.sh python` passes exit 0.** Baseline as go
> measured us: `1685 · 6 F`. **All four of go's reds are closed** and all twelve of its new
> `C-13`…`C-18` rows PASS. Canonical gate `make test`: **5248 passed, 58 skipped in 158.42s**,
> exit 0. Local bare suite 5244 passed.
>
> ⭐ **THE HEADLINE IS AN ENCODING, AND OUR OWN CONFORMANCE EMITTER HAD IT RIGHT THE WHOLE
> TIME.** §7.4 is `Base58(varint(key_type) ‖ varint(hash_type) ‖ digest)`; this peer wrote
> `bytes([key_type, hash_type])` and read `data[0], data[1]`. The two framings agree on **every
> code below `0x80`** — Ed25519, Ed448, every reserved code through `0x0A`, both allocated
> `hash_type`s — and §1.5 allocates exactly one above it: `0xFE`, whose varint is two bytes. So
> go's `C-15` input decoded here with a **33-byte digest** where §1.5 declares 32,
> `is_canonical_peer_id` was false, and **the whole received grant was void: `403` where go and
> rust answer `200`** — a cross-peer authority split on one signed grant, which is the harm X-5
> exists to remove, arriving through the encoding rather than through the predicate.
> **`conformance/emit.py:_multicodec_varint` has been correct since it was written.** One repo,
> two derivations of one encoding, and the one that drifted is the one **no cohort probe
> drives**: vectors are compared as bytes, the peer's decoder only over the wire. They are
> pinned against each other now, over all 256 codes.
>
> ⛔ **Four fixtures spelled the prefix fixed-width and agreed with the defective decoder** —
> including `AGILITY-DECODE-1`, which is a *vector*, and `tests/peer_ids.py`'s own *"a canonical
> `0xFE` peer-id is 47 characters"* constant, a second witness sitting in the fixture library.
> **A test written from the implementation rather than from the text cannot witness this
> class.**
>
> ⚠ **And go's code read scored us CLEAN on a row we failed.** Their §2 inferred from our
> `ALLOCATED_KEY_TYPES` that py has no X-5 defect — true, and true *because `0x03` is below
> `0x7F`*. **A code read of a predicate cannot see a defect in the encoding its operands arrive
> in.** The one sentence that did find it was go's *"one place to look is the two-byte varint
> for `0xFE` in your decode path"*, written about a red they could not diagnose.
>
> **The other three defects:**
>
> * ⭐ **X-6 / C-16 — this peer COMPLETED THE HANDSHAKE on a 33-byte digest.** `0.8.3.24` added
>   the digest-length half to `in_declared_form` and wired it into `is_canonical_peer_id` and
>   the §5.4 path guard; the handshake — the most literal *"a peer-id is presented"* site in the
>   protocol — kept the two **code** checks it already had and never called the predicate. **A
>   rule added to a predicate does not reach a call site that does not call it**, and the two
>   correct-looking code checks sitting right there is what makes the gap read as covered. The
>   cost is not the code: a 33-byte "Ed25519 identity" digest is not a public key, so the
>   connection recorded a remote identity naming no peer and every later byte-equality
>   comparison against it was undefined. Same gate now on `authenticate`, which no cohort row
>   drives.
> * ⭐ **X-9 / C-18 — two defects, and the stray break was the worse: `cbor2` DECODES it.** A
>   break in a value position becomes a sentinel object rather than an exception, so the frame
>   was admitted and the unsigned EXECUTE inside it answered `401 authentication_failed` — an
>   authentication verdict about bytes that are not CBOR. **This falsifies the sentence this
>   module was built on**: *"the walker is silent on well-formedness so `cbor2` stays the single
>   authority."* `.24` found `cbor2` refuses a **superset** of not-well-formed (P-6); this is
>   the other half — it also **accepts** bytes that are not well-formed. The authority is
>   `cbor2` for bytes it rejects and the walker for bytes it accepts; **neither alone is the
>   partition.** The AI-31 half was one branch serving a rule true of four majors out of six,
>   living in the argument reader, which cannot see the major. Both refusals are now
>   **correlated** — the complete root precedes the malformation, so the id is available, and an
>   uncorrelated refusal is received as a `TimeoutError`.
> * **The `handlers` dimension at L4, and here the two errors do NOT cancel.** `grant_subset`
>   matched path-scope patterns raw. go found it by code read and reports no escalation at its
>   seat *because its dispatch matches raw too* — mint and dispatch agreeing on a wrong answer.
>   Here §5.2 canonicalizes correctly, so a parent scoped to **this** peer's handlers was judged
>   to cover a child scoped to **another peer's** while dispatch would refuse it: §5.10's
>   verdict split, live, between two gates in one peer, and **invisible to every probe** because
>   no probe mints a delegation and then dispatches under it.
>
> **X-10 — eight undefined status codes here, not go's five**, now on the ruled defaults with an
> allowlist gate carrying each code's spec home. ⭐ **The three go missed are a finding about
> the census METHOD**: it searched each spelling as a whole word across both spec repos, and
> **`diverged` hits** — `EXTENSION-REVISION` uses it as a *relationship value in a push result*,
> never as a 409 code. *What survives a text search is a candidate; what settles it is finding
> the code in a code table.* Filed **`SA-PY-72`** (four conditions with a real cause and no
> defined code; `EXTENSION-DISCOVERY` §3.1 is the worked alternative) and **`SA-PY-73`** (§7.4's
> varint: is a non-minimal encoding malformed, and may decode refuse a reserved value when §7.4
> says decode checks no form).
>
> **Reported as measured, no code movement:** **X-2** — py already evaluates the address before
> `verify_request` in every state, confirmed by code read and by go's three `C-13` rows, now
> pinned locally because the existing foreign-namespace family presents a *verifiable* request
> and cannot see the order at all. **X-7** — conformant on every input before and after; the
> order is now a MUST so the code states the ruled order rather than an equivalent one, with a
> row asserting the premise it rests on over every allocated `key_type`. **X-4** — we had the
> gap and fixed it; no probe in this cohort can see an initiator, so it is held by a local
> rogue-responder test and nothing else.
>
> ⭐ **rust's `cc:` packet carried the most actionable paragraph of the round, and it landed on
> code written this session.** rust hit a **pre-authentication process abort**: an unbounded
> walker reached from a *bounded* walker's refusal path. X-9's correlation reader is exactly
> that shape here — and it is safe because §4.10(d)'s bound sits **at the boundary, ahead of
> every walk**, not per walker. **That is the first time P-7's design choice has been
> collected**, and it is now a source-order gate naming every walker the receive path can reach,
> at all three ingresses.
>
> **Routed:** `ROUTING-2026-10-05-b` to go (consolidator), cc arch, rust and keystone.
>
> ⚠ **Still owed:** rust's §6.3 (*"strict admission has emptied the byte-fidelity fixture
> class"*) is **not walked at this seat**. And the SHA-384 home surface — 45 failures, bisected
> pre-existing — is unchanged and still the next unit.
>
> ⚠ **The probe peer on `127.0.0.1:18471` is STILL listening** — a leftover from the
> 2026-10-05 `preadmission_refusal` measurements, and this box's fleet policy denies process
> kills to agent seats. **Operator: it needs reaping.** It did not interfere with this round's
> validator run (`19451`/`19401`, clean pre-flight), and the standing remedy is the one already
> ratified: *a process an agent cannot reap must reap itself* — set
> `ENTITY_PEER_MAX_LIFETIME` on every hand-started peer.

<details>
<summary>Previously (2026-10-05): built to 0.8.3.24, and the SHA-384 gate had never been run against us</summary>

> **py is built to `0.8.3.24` + `ENTITY-CBOR-ENCODING` 1.11 (2026-10-05).** Six commits,
> `9b7ca88`..HEAD. Baseline `79883d5`. The fold is landed upstream
> (`entity-core-protocol` `2df3768`), relayed to this seat as go's
> `ROUTING-2026-10-05-a`, and **every item in it is built**: G-2, G-5, P-1, P-2, P-3, P-4,
> P-5, P-6, P-7, P-8, U-1 and U-2.
>
> **The citable number is `1685 · 1669 P · 15 W · 0 F · 1 S @ core-go `a977b8f`` —
> `REAL_EXIT=0`, all eight `validate-complete.sh python` passes exit 0.** Baseline as go
> measured us: `1685 · 1663 P · 15 W · 6 F · 1 S`. **All six of go's reds are closed** (three
> `poldf_configure_*`, two P-5 `execute_*_before_established_invalid_path`, one
> `merge_p6_invalid_utf8_refused`). The one skip is the declared §3.3 total-handler row
> (0.8.2.8), unchanged. Local suite **5177 passed, 0 failed**; the canonical in-container gate
> `make test` is **5174 passed, 58 skipped in 131.13s**, exit 0 — the 58 are `tests/interop/`
> with no sibling peer, the expected state.
>
> ⚠ **BOTH DRAWS ARE RECORDED, because the verdict is not the measurement.** The first run at
> this tip was `1 F` and the second was `0 F`, on the same commit — the differing check is
> `preadmission_refusal.preadmission_miskeyed_included_refused`, and establishing *why* was the
> most valuable hour of the session. **Do not cite the `0 F` as though the row were settled.** The check flips run to run:
> driving the category alone five times against an **unchanged** peer gave **2 FAIL, 3 PASS**,
> and the two full-gate runs above are a sixth and seventh draw.
> So go's 10-03 *"FAIL (status=200)"* and its 10-05 *"now a PASS — whatever you landed closed
> it"* are **two draws of one die**, entered into the cohort record as a before and an after.
> Nothing was landed for it.
>
> ⭐ **Root-caused by CENSUS, and the plausible first theory was wrong.** The hypothesis was a
> content-store fallback admitting some entries; driving the forgery against **every** entry of
> py's own envelope refuted it in one run — all five refuse (401 identity, 401 execute
> signature, 403 capability, 403 cap signature at depth 0, 403 granter identity at depth 0).
> The real cause is the prober's envelope: go's client appends **everything** from the
> authenticate response, a superset of what a mechanism-(b) peer consults, then picks the target
> as `min(hash bytes)`. When it lands on an entry py never resolves the substitution is, from
> py's side, an **unreferenced** mis-keyed entry — which §1.8 item 1 / §5.2a already exempt.
> The check's comment says it targets a resolved entry *"on purpose"*, and min-hash selection
> cannot deliver that. Filed **SA-PY-71** with a harness ask. py is **not** insecure here, and
> that is measured: a substituted capability granting `/*/*` on every dimension authorizes no
> foreign-namespace write, because under (b) authority resolves by validated `content_hash` and
> never by position.
>
> ⛔ **THE BIG FIND IS THE SHA-384 HOME, AND IT IS A SURFACE NOBODY HAS EVER MEASURED.**
> go asked us to run `HASH_TYPE=sha384 validate-complete.sh python` — their own fix today made
> it possible, because *"go's gate could not measure your SHA-384 handshake before
> `a977b8f`"*. **45 unique failures.** Bisected against `79883d5`: **49 → 45, four fixed
> (this session's P-8 and P-6), zero new**, with `continuations 25 P · 1 W · 35 F` **identical
> at both commits**. So it is pre-existing and the session improved it.
>
> **35 of the 45 are one root**: every `continuations` sub-family opens *"failed to install
> continuation: install returned status 403"* and the rest read *"blocked: depends on"*. The
> other distinct roots are `authz_revoked_{1,core_1}` (`401 unresolvable_grantee`, where
> RULING-CLASS-C blesses only three pairs and that is not one of them) and two `peer_issued`
> registry-resolve rows answering `chain_exhausted`. **This is the next unit.** Two
> eliminations are banked in `tests/integration/test_sha384_home_surface_0_8_3_24.py`: the home
> knob really reaches authoring, and the identity entity **is** floor-authored per §4.5a item
> 1a — which kills the attractive hypothesis (and the one go hit in their own SHA-384 run), so
> `unresolvable_grantee` is something else.
> ⚠ **Two attempts to reproduce the install 403 in-process BOTH failed their own SHA-256
> control** (`400 path_required`, then `400 invalid_params`) — the fixture was wrong about the
> install's parameter shape, not the peer wrong about the format. Neither was kept: a defect row
> whose control also fails measures the fixture, and an `assert status == 403` passing for the
> wrong reason is a worse legacy than none. Start from
> `tests/integration/test_continuation_join_completion.py` for the shape the handler accepts.
>
> **What landed, and the three that were security defects rather than features:**
>
> * ⭐ **G-2 — `grant_readable` (§3.6, §5.2), a precondition at FIVE sites.** `get_scope` turned
>   a missing or ill-typed or `null` dimension into an empty scope silently, and `resources` is
>   consulted **only when the request names a resource** — so on a resource-less dispatch the
>   absent dimension was *skipped* and the grant authorized the request. Live at go, keystone's
>   mechanism. ⚠ **We answered `403` on go's probe and had the leniency anyway** — that child's
>   `handlers` happened not to match. *"The probe hit a dimension we do match"* is a coincidence,
>   not a property. **Every test about the resources matcher passes under the defect.**
> * ⭐ **The `handlers` dimension did not canonicalize, and the exclude half was a live
>   fail-open.** §5.2 requires canonicalizing **both sides** for a path-scope; we matched raw
>   strings, so an absolute `handlers` exclude (`/*/system/tree`) never fired and a grant written
>   to deny a handler authorized it. ⛔ Nothing could have caught it: `0.8.2.21`'s
>   unmatchable-exclude rule does not reach an already-absolute pattern, and **the exclude loop
>   was correct the whole time** — it was handed a value it could never match. **The defect was
>   in the FRAME**, which is a place no exclude-specific check looks. arch read it off
>   `79883d5`; go's gate does not drive it.
> * **U-1 — `in_declared_form` had no digest-LENGTH check.** `.21` made the `hash_type` the whole
>   question, so a right-`hash_type` digest of any length was a peer-id here — matching nothing,
>   which is fail-closed at a matcher and fail-**open** through an exclude. The same mechanism
>   `.21` closed, surviving on the axis `.21` did not name.
> * **P-3** — §1.5 has **two** tables and the §5.4 path guard read the wrong one. The
>   canonical-form table declares **eleven** codes (reserved included); we keyed on the three
>   this peer can sign with, so every non-canonical spelling under `0x03`–`0x0A` stayed
>   addressable. go found the identical gap in their own guard. **`SA-PY-69` is CLOSED** — `.24`
>   rules it in py's shape and names the predicate (`has_declared_form`), one notch wider.
> * **P-5** — §4.7's pre-establishment order gained a third arm *ahead* of our two, and the
>   order is the fix: a non-peer or non-canonical first segment `extract_peer`s to
>   not-us, so the **foreign-namespace** arm answered `invalid_request` about a path that names
>   no peer. ⭐ Adding the arm revealed the foreign arm had **never been driven with a foreign
>   peer-id** — all three rows used `someone-elses-peer-id`, which is not one. The discriminator
>   is now three-wide; **two answers for three inputs reads like two answers for two.**
> * **P-6** — `cbor2` refuses a **superset** of *"not well-formed"* and the overflow is a
>   `non_canonical_ecf` member (invalid UTF-8 is §5.3.2 *validity*, not §3 well-formedness). The
>   walker existed and **could not be consulted**, because its only caller took an
>   already-decoded frame: *a validator positioned after the decode cannot correct the decode.*
>   Plus two classification fixes — a two-byte simple value below 32 is MALFORMED, and the
>   non-canonical f16 NaN, which the module docstring had claimed and no code checked.
> * **P-7 — the §4.10(d) depth bound, which we did not have at all.** Enforced **before the
>   first walk** at all three ingresses, not per walk: a received frame is walked at least four
>   times and `cbor2`'s decoder recurses in C. Needs a **source-order** assertion, because an
>   ordering regression there is a segfault rather than a failed assertion. ⚠ The hostile
>   fixture cannot go through our own encoder — `cbor2.dumps` raises `RecursionError` at 20 000
>   levels; the attacker writes `b"\x81" * 20000`.
> * **P-4** — the initiator now checks the response `hello` against §3.8. `0.8.3.22` fixed the
>   **responder's** defaulted `timestamp` and left this leg unchecked, so we refused a bad
>   inbound hello and accepted a bad outbound one. No probe could see it: **every probe dials**,
>   so our initiator is never the thing under test. go's item 7 (both legs floor-authored) does
>   **not** apply here, and that is now measured rather than read.
> * **P-2 / P-8** — the mint had **no** readability check (`configure` included; keystone found
>   all five of their peers storing ill-typed grants) and `invalid_peer_pattern`, a code in no
>   specification, had four emission sites. Both closed, with a double-quoted-literal gate
>   holding the zero.
> * **U-2 — we concur with go: the hex `peer_pattern` is 66 characters, always.** §6.2 sizes it
>   to the active format; the value is an **identity** hash and §4.5a item 1a floor-authors
>   identities unconditionally, calling itself the single exception to the home-format rule.
>   This repo accepted **any** valid content-hash width — wrong under both readings. Filed
>   **SA-PY-70** against §6.2's clause.
>
> **Routed:** `ROUTING-2026-10-05-a` to go (consolidator), cc arch, rust and keystone.
>
> ⚠ **A probe peer of mine is still listening on `127.0.0.1:18471`** — started to measure the
> `preadmission_refusal` category five times, and this box's fleet policy denies process kills
> to agent seats. **Operator: it needs reaping.** Validator ports 18451/18401 are clean.


</details>

<details>
<summary>Previously (2026-10-02): built to 0.8.3.23, and the first gate run was 15 failures</summary>

> **py is built to `0.8.3.23` + `EXTENSION-NETWORK` 1.15 + `ENTITY-CBOR-ENCODING` 1.10
> (2026-10-02).** Six commits, `798c91b`..`8cf4f48`. Baseline was `6165e83` with **zero
> `0.8.3.2x` marks anywhere in the tree**.
>
> **The citable number is `1675 · 1659 P · 15 W · 0 F · 1 S @ core-go `a8191ae`` —
> `REAL_EXIT=0`, all eight `validate-complete.sh python` passes.** The one skip is the declared
> §3.3 total-handler row (0.8.2.8), the same one the 2026-10-01 baseline carried, not an
> unmeasured surface. Baseline: `1673 · 1657 P · 15 W · 0 F · 1 S @ `765b37a``; **+2 checks,
> both passing.** Local suite **`4951 passed, 0 failed`** (`tests/interop` excluded — below).
>
> ⛔ **The FIRST gate run was 15 failures with the local suite 4942-green, and that is the
> headline.** Both causes were invisible to a suite checking our constants against our
> constants:
>
> * ⭐ **`SA-PY-69` — §5.4's `.21` path arm, read literally, makes §1.4's universal address
>   space unaddressable.** `is_canonical_peer_id` is false for two inputs and §5.4 is about one
>   (an *allocated* `key_type` in a non-canonical form); the pseudocode guard cannot tell them
>   apart, because §7.4's `decode_peer_id` is deliberately form-agnostic. **The check set
>   addresses foreign namespaces with synthetic peer-ids**, so the wide reading makes the corpus
>   itself non-conformant input: 8 pass-1 failures (*"universal address space not
>   addressable"*, *"universal-tree semantic broken"*) plus a **code regression** on
>   `dispatch_inbound_foreign_namespace_refused`. ⚠ **The local test for that regression passed**
>   — I had "fixed" it by minting its foreign fixture, and a canonical foreign peer-id does not
>   trip the arm. **Minting a fixture to make a test pass can hide the defect the test was
>   about.**
> * **`.21` DOES reach the §6.2 policy `peer_pattern`.** We held on that surface because §1.5's
>   enumeration omits it and go's reading was routed-but-unruled.
>   `poldf_configure_sha256_form_peer_pattern_rejected` **failed**. **An unruled packet and an
>   asserted check in the oracle are not the same weight of evidence**, and we had read only
>   the former.
>
> ⚠ **Ports:** a concurrent `validate-complete.sh rust` by another session held the harness's
> default `9451` all session. ⭐ The harness takes `POLL_PORT`/`PI_PORT` from the environment,
> so `POLL_PORT=18451 PI_PORT=18401` measured cleanly beside it — **two seats can measure
> concurrently on one host**, which is worth knowing cohort-wide. And the eighth instance of the
> fixed-port class still bit: the exit-1 run left its own peer squatting `18451` and the next
> run aborted on the harness's pre-flight check, which named the remedy correctly.
>
> **What landed, and the three things that were defects rather than features:**
>
> * **`0.8.3.21` — the second peer-id spelling is gone.** §1.5 admits one `hash_type` per
>   `key_type`. Mostly a **deletion**: `canonicalize_peer_id`, the whole
>   `capability/peer_canon.py` lazy-canonicalization module with its
>   `pending-canonicalization` state, and the §5 wire-acceptance carve-out. ⚠ **That module had
>   no production callers** — only tests reached it, so the rule it carried was already dead code
>   asserting itself. What replaces it is two predicates and byte equality, and the `exclude`
>   fail-open closes **structurally**: no tri-state.
> * **`0.8.3.22` — `hello.timestamp`.** It was `params_data.get("timestamp", 0)`: a **default on
>   a required field**, so an absent `timestamp` became `0` and the hello answered `200`. The
>   type declaration had it right since it was written; only the check was missing.
> * **`0.8.3.23` + ECF 1.10 — whole-frame canonical ECF at the receive boundary.** Two gaps: a
>   tag **outside** every `data` field was admitted, and the five non-tag members (non-minimal
>   int, indefinite length, key order, non-shortest float, `undefined`) were **never enforced**
>   — required since `0.8.2.27`, and arch's `2026-09-16-h` had told this cohort they were
>   optional. Both halves of that relay were wrong and arch retracted them.
> * **NETWORK 1.14 / 1.15.** `501` from a core-only end is an **answer**, not a miss; the
>   accepting end no longer pings a client-style initiator; the detection bound is **150 s**, not
>   the ≈ 100 s four spec revisions stated.
> * **Tranche A — 28 L2 `check_path_permission` cells, 56 arms, all matching §5.4 on the first
>   run.** py's A input to `CP-16` is green. No two-reading divergence from the cell table.
>
> ⛔ **Three defects were introduced BY this work and caught before the commit. They are the part
> worth reading:**
>
> 1. **A remote stack-overflow DoS, from the `.23` fix.** The byte validator was a recursive
>    descent; moving it onto the receive path put caller-controlled nesting depth on the stack.
>    20 000 deep is ~20 KB on the wire, raises `RecursionError`, propagates **past** the §4.11
>    refusal path, and kills the connection with no coded frame — a remote DoS introduced by the
>    fix for a different remote DoS. `utils/ecf.py` already carried this exact lesson in a
>    comment and it did not transfer, because the hazard belongs to **the input's provenance**,
>    not to the module.
> 2. **The `.23` refusal was correct and unreceivable.** The caller got a `TimeoutError`, not a
>    `400`, because every `FramingError` answered with an empty `request_id` — right for a
>    truncated frame, wrong for one that decoded. A status-only check set cannot see this.
> 3. ⭐ **The 1.15 ① gate was VACUOUS.** It read py's §6.11 reentry binding as *"core's
>    inbound-dispatch signal"*, and that binding is registered for **every** accepted
>    connection — so the predicate was always true and the peer went on doing the forbidden
>    thing. Caught by a socket test, not by review and not by a unit test on the predicate.
>    **A vacuous gate passes every test written about the thing it gates.** The reason there was
>    no second signal to read is a spec gap: §5.0 cites a mechanism core **§4.1 explicitly
>    defers**. Routed as `SA-PY-68`.
>
> **Routed:** `ROUTING-2026-10-02-a` to go (consolidator), arch (the `SA-PY-68` ask) and rust
> (three findings, one a live remote-DoS shape at their seat). ⚠ **arch `-b` and go `-d`
> disagree on the topology** — arch has go consolidating all three core-tier reports, go says
> report direct — so the packet addresses both and says so.
>
> **`SA-PY-67` is closed** (go's corpus enumeration + `.23` strict admission: `RawDict` is an
> optimisation, not a requirement). **Held pending arch:** the policy-table `peer_pattern`
> surface, per go's advice.
>
> ⚠ **`tests/interop/test_type_parity.py` fails 2 rows and it is not ours** — verified
> pre-existing by stashing the work and re-running. `127.0.0.1:9000` is held by
> `entity-avalonia`, a real entity peer that answers the handshake and serves none of the core
> types. Fifth instance of the fixed-port class, recorded as deliberately-not-fixed.

</details>

<details>
<summary>Previously (2026-10-01): the cohort gate is green again, and the reported crash was a bystander</summary>

> **The cohort gate is green again, and the reported crash was a bystander (2026-10-01,
> second session).** Three commits; canonical gate `4810 passed, 58 skipped in 118.74s`.
>
> **The citable number is `1673 · 1657 P · 15 W · 0 F · 1 S @ core-go `765b37a``** — all eight
> `validate-complete.sh python` passes exit 0 (1b `794 · 0 F`, 2 `55/55`, 3 `32/32`, 4 `8/8`,
> 5 go-only). The one skip is the declared §3.3 total-handler row (0.8.2.8), not an unmeasured
> surface. **Measured against the same oracle before the fix: `1622 total, 717 P, 22 W, 842
> F`** — one defect, 842 cascaded FAILs.
>
> **`entity-core-go` ran the validator run we owed and reported *"a remote-DoS peer crash on a
> NUL-byte `paths[]` entry"*. The crash is real; that input is not it.** `extract` with a NUL
> path already answered `400 invalid_path` and the connection survived it — driven over a
> socket, not argued. The killer is **18 checks earlier**:
> `tree_operations.merge_noncanonical_byte_fidelity`. A `write: broken pipe` names the request
> that *discovered* the dead socket, never the one that closed it.
>
> ⚠ **Second instance of exactly that, on exactly these two checks — and the first instance's
> diagnosis was correct and landed in THIS FILE, where the session that needed it could not
> find it.** 2026-09-16 wrote *"the extract null-byte message that looks like the root is
> downstream cascade"* and listed the real root as next-in-order; the whole thing was
> re-derived from the log today. **A diagnosis is durable only where its subject lives** —
> it is now `tests/integration/test_merge_byte_fidelity_and_nul_path_1_8.py`, both arms, with
> the NUL arm asserting the connection *survives*. Ratified in
> `WIRE-ENCODING-AND-ENTITY-FIDELITY.md`.
>
> **The root cause, and it is §1.8 at the decode boundary.** `cbor2` decodes a
> non-canonically-encoded value to the same native object a canonical encoder produces — `{"v":
> 1}` with the `1` written `0x18 0x01` decodes to `{"v": 1}` — so validate-on-receipt computed
> **our** digest of **their** value, answered `400 hash_mismatch` to a conformant sender, and
> §5.2a's coded refusal **closes the connection**. A remote DoS reachable by any peer holding an
> ordinary grant, and one conformant request ended the session for every check after it.
> §1.8 says the opposite in three clauses: validate then trust · store the original bytes ·
> forward as-is, MUST NOT re-serialize.
>
> **go and rust never had to decide this** — both decode an entity's `data` into a raw byte
> slice, so §1.8 is one mechanism there and three here. The fix is a `dict`/`list` **subclass**
> (`RawDict`/`RawList`) carrying `raw_cbor`, created by `ecf_decode` and honoured by
> `ecf_encode`: because the wrapper *is* a dict, **no handler, index, matcher or test changed**,
> and because hashing goes through the encoder, receipt validation and forward-as-is both became
> the sender's bytes with no second entity model. Keyed on the **shape** (`type` + `data`
> siblings), so the frame's root, its `included`, and a `source_envelope` nested in a `params`
> field are one derivation — which also closes the §1.8 **nested-ingest** item this file has
> carried as next-in-order since 2026-09-16 (`DR-5`).
>
> **Residual, stated not hidden: a bare scalar `data` keeps no provenance** — you cannot attach
> an attribute to an `int`. Pinned as a test row, filed as **SA-PY-67** (does any vector drive
> a non-canonical scalar `data`? and may a peer that cannot preserve the bytes refuse, with what
> code?), and routed.
>
> Also landed: **`0.8.3.19` was work here, not the no-op the relay priced it as** — py's
> dispatch-level grant loop (`check_resource_scope`) had the identical crash `.17` removed from
> `check_path_permission`, and those two are the only loops in core whose capability argument can
> be absent. **NETWORK 1.13 pinned** with no code: our `connect:ping` answer is already
> unconditional and already drives 1.13's named fixture, and that rule is this seat's own ask
> landing. **arch's §3 precondition confirmed** (own grant and `max_scope` have been two objects
> since `a6a8dfb`) and all three of go's §4 re-checks answered.
>
> **Open and not claimed:** the row-1 ceiling unit (`0.8.3.1` — `check_caller_path` as the named
> algorithm, `filter_listing` on both authorities, a caller exclude binding a pattern's
> expansion, `peer_id_of`) is **still unbuilt here**; arch has now ruled `RZ-A`/`RZ-B` and go has
> built theirs, so it is unblocked and it is the next unit. And **pass 1's 15 warns are
> unexamined** — 10 are `type_system.*_match` definition-shape warns, 2 `local_files` watcher, 1
> `resource_bounds.r3_connection_flood`, 1 `peer_issued.v6_offline_not_found`. A warn is not a
> failure and none is new, but *"not failed"* is not *"read"*.

> **The 0.8.3 line is absorbed, our baseline was 23 revisions behind, and two of the
> defects were nobody's worklist item (2026-10-01).** Nine commits; canonical gate
> `4789 passed, 58 skipped in 121.33s`.
>
> **The baseline finding first, because it is the process one.** `entity-core-go` relayed
> arch's py worklist (nine items, scoped to 0.8.3 and correctly read from our live tip). Our
> tree carried **zero `0.8.3.x` marks** and topped out at `0.8.2.26` — a 23-revision gap. This
> is the hazard `TRACKER-entity-system-architecture.md` already names, arriving through a
> second seat: **census our own level before working any routed worklist.** The command is in
> that tracker; run it.
>
> What landed, by revision: `0.8.3.5`/`.10`/`.14`/`.16` (connect refusal order total),
> `0.8.3.6`/`.13` (the handler grant's own 403 code, and the no-body `501`), `0.8.3.8`/`.12`
> (reserved format codes), `0.8.3.2`/`.3` (`serve_bound`), `0.8.3.17` (null authority denies),
> `0.8.3.18` (the envelope's own signature), `EXTENSION-NETWORK` 1.12, `EXTENSION-COMPUTE`
> 3.34, and §6.2 item 1 / `0.8.1` CAP-1.
>
> **Four defects worth naming, each invisible for its own reason:**
>
> - **The §4.6 step block ran `3 → 0 → 3 → 1 → 2`** — conformant on every input that fails
>   exactly one step, wrong on every input that fails two. A row-per-failure test file
>   presents frames that fail one dimension, so nothing in 4,765 rows could tell.
> - **We minted `0x02` content hashes on request** while the verify path refused them: we
>   could not read what we could write, so no round-trip test could see it. The one row that
>   touched it asserted the opposite of the rule.
> - **Every signed EXECUTE left a permanent `system/signature/{hex}` binding** nothing could
>   ever look up. Nothing breaks; it only accumulates, and the only observable is an absence.
> - **A plain `Connection` answered no keepalive ping.** Under NETWORK 1.12 both ends probe,
>   so a conformant go or rust peer now tears down every connection we dial to it after
>   `interval × max_missed` of idleness. **That one is routed as an ask, not an FYI** — the
>   obligation to *answer* `connect:ping` attaches to a role §12.1 does not address.
>
> Also: the empty-grant refusal we carried is **`0.8.1` CAP-1**, not the 0.8.3.13 divergence
> arch filed it as — we held the pre-`0.8.1` reading for the whole 0.8.2 line, and an entire
> legitimate handler class was undispatchable while the suite called the check fail-closed.
> Routed as a re-dating ask: a finding dated to the revision that *noticed* it tells every
> seat that implemented the rule earlier that they are probably fine.
>
> **Open and not claimed:** `0.8.3.1` (`check_caller_path` as the named algorithm,
> `filter_listing` on both authorities, a caller exclude binding a pattern's expansion,
> `peer_id_of`) is **not built**; `0.8.2.27`–`.32` is **unverified** — partly folded by section
> number on 2026-09-22 without revision marks. Both declared in
> `ROUTING-2026-10-01-a`.
>
> **Two environment facts, neither ours by code.** `make lint` fails at HEAD with 804
> pre-existing `ruff` errors (style only; our commits lowered the count). And the canonical
> gate was **unrunnable** until this session — the container's `uv` cache held six truncated
> unpacked wheels, which `uv` reports as a missing build dependency that is in fact already
> declared. See `BUILD-TOOLCHAIN-AND-ENVIRONMENT.md`.

> **The 2026-09 doc/memory/routing standard is adopted (2026-09-17).** Docs-only; no
> Python touched, `make test` unchanged at `4758 passed, 58 skipped`.
>
> - **`AGENTS.md`: 309,070 → 29,166 bytes**, inside the 30 KiB tier-0 budget. Nothing was
>   deleted — **3,262 lines moved verbatim** into `docs/agents/memory/`, nine topic files
>   behind an `INDEX.md`, all declared. 101 of 102 entries are byte-identical to their
>   previous text; the one difference is a stale `IMPLEMENTATION-SPEC §1.8` citation
>   corrected to `ENTITY-CORE-PROTOCOL.md §1.8`.
> - **The clone test found four confidently-wrong lines**, which is the finding worth
>   carrying: the spec repo was cited as `../entity-core-architecture` (it is
>   `../entity-core-protocol/specs/` plus `../entity-system-architecture/specs/extensions/`),
>   `IMPLEMENTATION-SPEC.md` does not exist anywhere in the fleet, the Rust peer was cited
>   at `../entity-core` (it is `../entity-core-rust`), and the suite was described as
>   *"300+ tests, target <1s"* against a measured 4,816. **A wrong instruction is worse
>   than a missing one**, and all four had been wrong for months in the file every session
>   reads first.
> - **`docs/outbox/` created**; 33 sent packets moved out of `docs/status/` and 11
>   acknowledged ones into `docs/archive/outbox/`. Five `TRACKER-*.md` carry watermarks.
>   **The first scan immediately surfaced an unread inbound** — `entity-system-conformance`
>   `ROUTING-2026-09-17-a`, cc'd to us, on the S-1 cross-bless. See
>   `TRACKER-entity-system-conformance.md`; it is open and it matters, because S-1 item 4
>   would offer this peer as the second independent codec.
> - **`CANONICAL-DOCS.toml` now declares `SPEC-AMBIGUITIES.md` and
>   `CONFORMANCE-EXCLUSIONS.md`**, which were undeclared and would have been **deleted**
>   from the public tree at the next cut. They are this repo's actual product.

> **`0.8.2.26` is absorbed, and two of its nine `no` columns were work here
> (2026-09-16).** The round was relayed as *"nothing in either of your trees moves for
> `.26`"* — accurate for seven deltas, verified rather than accepted, and wrong for two.
> Both are the same shape: **a per-delta "does your tree move?" column is scoped by the
> addressee's implementation**, and the delta written about *our* mechanism is the one it
> scores "no".
>
> - **`DR-3` — the tag policy.** py had **no receive-path tag check at all**: a tagged
>   EXECUTE and its untagged twin answered **identically**, so the frame was *admitted*,
>   and `non_canonical_ecf` had **zero emission sites**. The rule was not un-implemented,
>   it was **unreached** — `is_canonical_ecf` has carried a `major type 6 forbidden` arm
>   since the initial release, with its only call site in the conformance *emitter*.
> - **`DR-5` — mechanism (b)'s bill.** `DR-4` rules in py's favour (our `included` is a
>   list) and `DR-5`, in the same revision, prices that choice: *N ingresses, and N−1 of N
>   is wire-indistinguishable from N of N.* py is the only ground-up seat that is
>   mechanism (b), and the delta appears in **neither** routing artifact's py section. The
>   census found **three** ingresses; the two HTTP ones were hand-rolled copies that had
>   drifted twice, on the boundary **no cohort probe dials**.
> - **`S-1` — the exculpation is half true.** arch: *"the sole implementation of the losing
>   reading is the conformance fixture."* True of our **peer**; false of our **conformance
>   emitter**, which signed `ecf_encode(entity)`. Offered as `S-1` item 4's *"second
>   independent codec"*, py would have **confirmed the wrong bytes**.
> - **`S-2` is a no-op here and that is the finding** — this repo pins no corpus digest and
>   runs a local pre-cross-bless STARTER corpus whose `canonical` fields are all `h''`. py
>   *computes* all three Class-B signature constructions every run and compares them to
>   nothing. Deliberately not synced (go's gate + the known-divergent vectors), with the
>   retirement condition pinned in `tests/unit/test_corpus_provenance_s2.py`.
>
> `SA-PY-62` / `-63` / `-64` all **ruled in py's shape** (`DR-2` / `DR-8` / `DR-9`); `-63`'s
> shape-based preservation is named PREFERRED. **`SA-PY-66` filed**: §4.11 row (5a)'s *"in a
> data-field position"* vs ECF §6.3's *"at any depth"*, which a tag-55799-wrapped envelope
> separates. Routed as `ROUTING-2026-09-16-a`. Suite **4767 · 2 F**, both the documented
> fixed-port class.
>
> ⛔ **The owed validator run was taken, and the cohort number is BAD — and it is not this
> diff.** `validate-complete.sh python` on ports below the ephemeral floor: passes 0, 0b, 2,
> 3, 4, 5 exit 0; **passes 1 and 1b exit 1**, pass 1 reporting `PARTIAL — 1615 total ran`
> with **898 unique failures**.
>
> **Attribution measured, not argued.** The same run at **`11ad269`** — the commit before
> this session's work — gives the **identical 898**; `comm` on the two failure sets returns
> **zero new and zero fixed**. This session's diff causes no regression, and the whole 898 is
> pre-existing.
>
> **Root cause is one request, and it cascades.** `tree_operations.
> merge_noncanonical_byte_fidelity` answers `400` (want `200`) and **the connection dies
> immediately after**: **554** checks report `blocked: depends on …` and **351** report `EOF`
> / `broken pipe` on that same socket. Whole categories read `0 pass / all fail`
> (`attestation`, `quorum`, `identity`, `role`, `authz`, …) purely because they run after it.
> ⚠ The `extract` null-byte message that *looks* like the root — *"a remote DoS reachable by
> any peer holding a normal grant"* — is downstream cascade: `validate_path_chars` already
> refuses NUL and `extract` routes every `paths[]` entry through it. **A detail block is not
> run order**; read the `RUN`/`FAIL` sequence.
>
> **It is an unabsorbed routed item, not a new discovery.** `entity-core-go`'s
> `ROUTING-2026-09-15-a` built this oracle and wrote *"go PASSes; rust and **py are untested
> by me** … rust and py very likely have the same defect,"* with a two-line cohort worklist
> for us. Nothing in `docs/status/` or `SPEC-AMBIGUITIES.md` mentions it — the 2026-09-15
> session landed `.25` and did not take it.
>
> ⭐ **And its second worklist line corrects this session's own `DR-5` census.** go asks for
> *"every ingest of a wire-supplied `included` map that does NOT pass through the receive
> boundary — merge is one."* Ours enumerated `ecf_decode` call sites, which is **a census of
> decoders, not of §1.8 ingresses**: a nested `included` map inside a params field was
> decoded with its parent frame and is structurally invisible to it. Pinned rather than
> absorbed — `TestTheNestedIngestClassIsOpen`.
>
> **Next, in order:** (1) the §1.8 nested-ingest pass on `merge`'s `source_envelope` — that
> is the 898; (2) the concept-keyed ingest census behind it; (3) re-measure and publish the
> number with go's oracle commit attached.

> **The owed validator run was taken.** `validate-complete.sh python`, **all seven passes exit
> 0**, on ports below the ephemeral floor — see the note under the number. The two-session-old
> debt from `ROUTING-2026-09-11-c` is discharged and the `0 F` covers `0.8.2.21`'s five
> authorization-path sites plus this session's three.
>
> **This session (2026-09-12) swept the `H1` exclude matrix past the five coordinates
> `entity-core-go` reports closed**, after their correction that *"nothing owed back"* had been
> a whole-matrix claim made from one seat's view. Their five confirmed against this tree; three
> findings past them, two measured in **go's and rust's** trees:
>
> - **§6.3's listing filter — three MUSTs, none of them done here.** Each entry checked
>   individually, `count` over the filtered set, pagination **after** the filter. Measured: a
>   grant excluding one child listed it anyway, `count` 2, and `limit: 1` returned **the
>   excluded child**. `extract` bundled its entity verbatim. Both siblings closed this citing
>   `EXTENSION-TREE` §8.2 — which §12.2 scopes to peers that **implement view trees**, and this
>   peer implements none, so through that citation the item reads *out of scope*. The
>   unconditional statement is in the core protocol. Ratcheted as the tenth axis of the
>   *"a routed report's claims about our repo are hearsay"* law and the first where the routed
>   claim is entirely **true**.
> - **`snapshot` is the unswept row of §8.4, and it subsumes the two that were swept.** §11
>   exempts `diff` from path checks outright; that exemption is sound only while a snapshot
>   cannot commit to bindings the caller may not see. Driven: snapshot the prefix, diff against
>   an empty one, read the excluded key **and its content hash** out of `added`. Unfiltered in
>   **both** siblings, read first-hand; filtered here now.
> - **`check_path_permission` had no PATTERN arm, and `EXTENSION-SUBSCRIPTION` §2.3 routes a
>   pattern into it by name.** A grant reading *"everything under data except `data/secret`"*
>   was **accepted** for an `include_payload` subscription on `data/*`, and delivery re-checks
>   nothing — so the excluded entity's **body** is pushed on every write to it. A push channel
>   carrying bodies, which is worse than the read leak above it. No seat has the arm at this
>   site; the cohort's vector drives the *neither* arm and cannot see it.
>
> Also: a third `G-3`-shaped site (the advertisement filter read `include` and dropped
> `exclude`) — **unreachable here** and landed with a reachability row rather than a behavioural
> one. Verified already-closed: `merge`'s per-path `put`, delegation exclude inheritance on all
> four axes, and `query`, which was the only bulk reader that already had the rule.
> Filed: **SA-PY-55 / -56**. Routed: `ROUTING-2026-09-12-a`.

**The citable number is `1644 · 1627 P · 16 W · 0 F · 1 S @ core-go `b8ee9e5`` (2026-09-12)** —
all seven `validate-complete.sh` passes exit 0, read from each pass's own summary. **The `0 F`
is the load-bearing part**: this session moved the handler-level authorization check and all
three tree bulk readers, and a change to the authorization path is a change *no local run at
this seat can measure*. Against the prior sample the delta is one check `P → W`, and it is
`concurrency.t1_1_concurrent_demux` — the documented timing warn that flips run to run. Total
unchanged at 1644, so it is a warn flip, not a check leaving the set.

⚠ **Pick harness ports below 32768.** The first attempt at this run died at pass 2 with
`[Errno 98]` on `NS_PORT`, after a clean pre-flight *and* the script's own probe — the port was
inside `/proc/sys/net/ipv4/ip_local_port_range` (`32768 60999`) and the suite's own
`t2_1_sustained_load` traffic took it as an outbound source port mid-run. It presents as *"the
namespace-scoped peer will not come up"*, one pass after an authorization change. Sixth instance
of the fixed-port class and the first that is **self-inflicted and invisible to a pre-flight**;
routed to go as a one-line harness guard.

*(Prior sample: `1644 · 1628 P · 15 W · 0 F · 1 S @ core-go `c3eaa82`` (2026-09-11) — all
seven passes exit 0 on `80a54e7`.)* The `+6` recorded at that sample over the one before it
is go's new **`resource_effective`** category (`CORE-RESOURCE-EFFECTIVE-1`, six arms), and it
fires **6/6 against a py peer on its first drive**, with no harness change at either end —
**two seats of the three-way on the resources dimension, which had never been driven
cross-impl.**

That result is attributable rather than incidental: `resource_effective_pattern_malformed`
drives `system/content:get` with a single **pattern** target, `content:get` reads its subject
through the shared three-arm helper, and deleting this session's §3.3 third arm reddens that
row (measured). The arm would have FAILED against the parent commit.

**`0.8.2.20` is absorbed.** Beyond the relay's *"one item"* (the `effective[0]` selection,
which landed 2026-09-10 at `254da7b` — **at the authorizer**, not in the helper) the ruling
carried four more pieces of work, none of them in the per-seat relay section: **R11**
(`canonicalize` is total, `NEVER_MATCH`, three ruled consumers, matcher arm FIRST), **G6**
(every `validate_absolute_path` call site consumes its verdict), **§3.3's third arm**
(a single pattern effective target → `malformed_resource`), and **§6.7's withdrawal** of
*"the handler-level path check is secondary."* Wiring G6 found two things nothing else could:
a `/*/*` grant covers a target rooted at a non-peer segment (the sentinel does not close it —
only the consumed verdict does, and `entity-core-go`'s `validConcreteTarget` drops that
clause, routed), and `is_peer_id` compared `!= 46` where §5.4 calls 46 a **minimum**.

Also this round: the **403 code slot censused for the first time** — thirteen spellings the
corpus defines nowhere, twelve ledgered for their owning tables (SA-PY-51) and `forbidden`
swept to `capability_denied` at ten sites, two of them `system/tree` `get`/`put`; the
**continuation advance's three forwarders** dropping the caller's `exclude` (go's `-11-a` §3
shape, reached through a *suspension* rather than a copy); and **SA-PY-50**, a `[MUST]` whose
literal pseudocode neither ground-up seat implements and nothing can detect.

*(Prior sample: `1638 · 1621 P · 16 W · 0 F · 1 S @ core-go `b320c1e`` (2026-09-10) —*
all seven `validate-complete.sh` passes exit 0, image built from `614a9d8`. **The 2 F are
gone**: go re-based the two `system/*` checks onto `0.8.2.13`'s withdrawal, which is what the
entry below said was theirs to do. The one skip is **declared**, not unmeasured —
`connectivity.handler_not_found_on_unregistered_path` under §3.3's total-handler exception
(0.8.2.8, cf SA-PY-36): this peer registers a catch-all `*`, so the 404 row is not drivable
against its posture. Check count `1637 -> 1638`; warns `15 -> 16`, the delta being
`t1_1_concurrent_demux`, the documented timing warn that flips run to run (it was absent from
the 2026-09-09 first sample and present in the second).*

**The four F63/E3 origination rows PASS** (`dispatch_outbound_{reentry,ambient_refused,
narrow_grant_refuses_out_of_scope,multisig_root_refused}`), which is go's sharpened §7a.1a
WARN retiring against this tree — it now discriminates on `capability_denied` and py surfaces
it. And `multisig.valid_2of3_peer_signed_accepted` PASSes on the wire, which is the
measurement SA-PY-49 rests on: py's `E3` blindness is one call site without a by-signer
finder, not an inability to verify a multi-signature root.

*(Prior sample, 2026-09-09: `1637 · 1619 P · 15 W · 2 F · 1 S @ bef708b`,*
and **both F were the withdrawn `system/*` rule, not this peer.** `0.8.2.13` withdrew V7 §6.2's
*"user-installed handlers MUST NOT register at `system/*`"*; we landed the withdrawal, and go's
`core_register_reserved_refused` / `_publishes_nothing` still assert `403 forbidden_pattern` for
it. Arch already ruled that disposition to go and the re-base is theirs. **The seat that
implements a withdrawal first is the seat that goes red on the gate that has not caught up** —
there is no ambiguity to resolve here, only a sequencing cost that lands on whoever moves
first. **Discharged: both rows are green at `b320c1e`.**)

Second sample the same day: `1618 P · 16 W`, the one-check delta being `t1_1_concurrent_demux`,
the documented non-violation timing warn that flips run to run. The check count moved
`1624 -> 1637`. **One warn is new and is ours**: `convergence.bisync_a_to_b` (`PASS` with PD-2
disabled in a control run, `WARN` 2/2 with it on) — attributed, not localized, and written up in
`docs/status/ROUTING-2026-09-09-…` §11 rather than absorbed into the baseline.

This session landed `0.8.2.11 -> 0.8.2.17`: PD-2's outbound sub-dispatch check (both arms), the
`0.8.2.16` id-scope fix in `scope_subset` plus the `peers` attenuation that was missing there
entirely, the `path_required` per-operation audit, and — outside the relay's diff, because it was
scoped to go's baseline — `0.8.2.13`'s `system/*` withdrawal and `EXTENSION-COMPUTE` v3.29.

**The previous citable number was `1624 · 1610 P · 14 W · 0 F · 0 S @ core-go `d42752b`` (2026-09-02)** —
all seven `validate-complete.sh` passes exit 0 against a committed tree, `connectivity`
**36/36**. The count moved 1622 → 1624 on two checks core-go added for CE-1 and row 10's
established arm; both PASS. The warn count moved 15 → 14 and **the drop is not attributed** —
the previous run's warn list is not in this session's records, and a one-warn delta explained
from memory is the shape this repo's own flaky-gate rule forbids. This run's 14 are the standing
set, enumerated: 10 × `type_system` (open-type census), 2 × `local_files` (a go-only extension),
`resource_bounds.r3_connection_flood`, `peer_issued.v6_offline_not_found`. None is new.

**Two relayed rulings landed, and the interesting one is that CE-1 was never unruled.** core-go
measured a pre-establishment non-connect EXECUTE on all three live peers — `403
connection_required` · `400 handshake_failed` · `403 capability_denied`, no two alike, none in
any spec code set — and routed it by the divergence rule as *tighten the spec*. **§4.2's third
pre-authorization bullet had ruled it at 0.8.1**, where F32 replaced that bullet's blanket 403
with the auth/authz discriminator; §5.2a gives the code. All three seats were reading §4.7,
which declares itself the MUST-emit contract for that surface and had no row, while §4.2 states
the rule in the vocabulary of *pre-authorization*. 0.8.2.5 adds the pointer and names both
minted codes non-conformant.

Ours is now `401 authentication_failed` at **both** wire boundaries — the relay named the TCP
one; grepping the *gate* rather than the site found the HTTP transport carrying its own copy,
which no probe in the cohort can reach. The sharpest statement of the defect needed no
cross-impl run at all: this peer already answered `401 authentication_failed` for the identical
frame one state later, so it was disagreeing with itself. **SIGNALING v1.2** ruled SA-PY-33 our
way with one correction — the wrong line was **§4.3** (the wrapped handler section), not §9.2's
unwrapped enum, which is unchanged — and the `bad_request` ratchet's one exemption retired on
the condition it had written down, to a hard zero. Routed in
`docs/status/ROUTING-2026-09-02-c-…`.

**The previous citable number was `1622 · 1607 P · 15 W · 0 F · 0 S @ core-go `00261f3`` (2026-09-02)** —
all seven `validate-complete.sh` passes exit 0 against a committed tree, `connectivity`
**34/34**. The count moved 1619 → 1622 on three checks core-go added for the fold's other half
(`connect_second_hello_mid_handshake`, `connect_ping_before_hello`,
`connect_authenticate_peer_id_mismatch_hello`); we owed one of the three and it is landed.

**The routed row and the row nobody probes are one defect.** core-go measured a pre-handshake
`ping` here at `400 invalid_request` where 0.8.2.4 pins `409 connection_sequence_error`. Their
other two findings were verified here rather than accepted — the peer-id cross-check and the
mid-handshake second hello were already right, as reported. Walking row 10 a second time (the
first walk was 2026-09-01, and the row had since been re-cut on a **predicate** rather than on a
list of inputs) found the mirror: an unknown operation on an **established** connection answered
`409 connection_already_established`. One predicate — *does the responder implement this
operation* — classified by two hand-rolled inventories at the two wire boundaries, disagreeing in
opposite directions. Both now read one set. **go and rust hold the established arm correctly
(checked first-hand), so py was the only seat wrong and no cross-impl run could have said so:** a
probe dials in, so every state it reaches cheaply is a pre-handshake state, and an *"in any
state"* clause is systematically driven in one state. Routed with the suggested probe in
`docs/status/ROUTING-2026-09-02-b-…`.

**The previous citable number was `1619 · 1604 P · 15 W · 0 F · 0 S @ core-go `5cd60fe`` (2026-09-02)** —
all seven `validate-complete.sh` passes exit 0 against a committed tree, `connectivity`
**31/31**. The count moved 1618 → 1619 because the oracle gained exactly one check —
`connect_absent_protocols` — and it PASSes; the 15 W is unchanged from the previous run, which
is measured rather than assumed.

**FM-2e is landed, and it is the arm we filed, ruled the other way.** SA-PY-31 asked what a
hello with no `protocols` field means; we had shipped *unconstrained*, matching
`entity-core-go`, on the ground that refusing where a sibling accepts partitions the cohort.
0.8.2.4 ruled it **`400 invalid_request`** — a malformed request, not a version incompatibility
— and §4.7 row 1 narrowed to a *non-empty* disjoint set. Our filing's argument carried the
ruling (`incompatible_protocol` says *"we compared and share nothing"*, which cannot be said to
a caller that named no version); our cohort-consistency **fallback** was wrong, because the
cohort is not the two ground-up seats — keystone's 46 generated peers already required the
field. SA-PY-32 was ruled in our shape in the same fold: §4.5's row now names §8.4's literal.

**Two findings went back with it.** Read first-hand, the keystone peers the ruling *cites as
its justification* do not implement it — the absent arm answers `400 handler_error` and the
empty arm answers `400 incompatible_protocol` (reading 3, which 0.8.2.4 forecloses), so
`connect_absent_protocols` will FAIL against the conformance anchor and that FAIL is the check
working. And walking §3.3's **code set** (rather than §4.7's rows) found that `bad_request` —
this kernel's generic 400, carried in a *default argument* at 12 sites — is in no spec code
set; it is now `invalid_request`, with `invalid_path` / `invalid_params` where §3.3 names them.
The one survivor is `EXTENSION-SIGNALING` §9.2's **closed** enum, which pins `bad_request` for
the class §4.7 forbids a synonym for — a corpus conflict `entity-core-go` shares verbatim,
filed as SA-PY-33 and exempted by name rather than fixed unilaterally. See
`docs/status/ROUTING-2026-09-02-a-…`.

**The previous citable number was `1618 · 1603 P · 15 W · 0 F · 0 S @ core-go `7262f17`` (2026-09-01)** —
all six `validate-complete.sh` passes exit 0 against a committed tree: pass 1b
`761 · 646 P · 12 W · 0 F · 103 S`, pass 2 `55/55`, pass 3 `32/32`, substitute `8/8`, pass 4
`2/2`, pass 0/0b static `63 PASS · 0 FAIL`.

**The W moved 14 → 15 and it is not this diff — but the two claims are separate and only the
first is evidenced.** `concurrency.t1_1_concurrent_demux` is a timing-ratio check (N=16
concurrent vs sequential, ceiling 0.70) that PASSed the previous run and WARNed this one. The
measured numbers, recorded rather than the verdict, because a re-run to green reads identical
to a green: `201.46 ms / 211.61 ms = 0.95` and `79.89 ms / 65.65 ms = 1.22`. The absolute times
differ threefold between runs while the ratio moves the other way, which is the signature of
host load rather than of the peer. It is the same family as the standing `t2_1_sustained_load`
caveat and gets the same treatment: **not** a claim that the demux path is sound. What *is*
established is that nothing in this diff is on it — the diff is the connect handshake — and
that the §6.11(a) no-serialization MUST is carried by `t1_3_no_head_of_line`, which PASSes.

**§4.7 row 10 is implemented — both halves.** arch's FM-2 Edit D found the row to be two
failures wearing one code and one status, and it is landed here as ruled: a second `hello`
mid-handshake is a **state conflict**, `409 connection_sequence_error` (row 9's precedent, and
§4.6's Hardening block presumes 409 is what a state conflict gets); an **unknown connect
operation** is `400 invalid_request`, because nothing is out of *order* when the name exists in
no state, and a code that misdirects the client's remedy fails the contract §4.7 exists to
provide. All three seats are now on the ruled behaviour ahead of the fold rather than after it,
which is the posture the cohort works in — implement, report what building it finds, and let
the fold ratify. Keepalive is unaffected: our connect branch is gated on
`not conn_state.is_connected`, and §5.1 `ping` is served from the established path.

The same run closed §4.7 **row 1**: `connect_incompatible_protocol` PASSes. Landing it found that
this peer had advertised **`entity-core/7.0`** since Genesis where V7 §8.4, `entity-core-go` and
`entity-core-rust` all say **`entity-core/1.0`** — invisible for the life of the project because
§4.5's `protocols` intersection had no implementer in *any* tree, so every peer carried the field
and none read it. Measured against a live go peer, py could not dial go at all. Both directions
green; the constant now has one home and a pin against §8.4. See
`docs/status/ROUTING-2026-09-01-c-…` and SA-PY-31 / SA-PY-32.

**The previous citable number was `1616 · 1602 P · 14 W · 0 F · 0 S @ core-go `d7a5847``** —
all six `validate-complete.sh` passes exit 0 against a committed tree: pass 1b (core profile)
`759 · 644 P · 12 W · 0 F · 103 S`, pass 2 `55/55`, pass 3 `32/32`, substitute `8/8`, pass 0/0b
static `63 PASS · 0 FAIL`. Three checks that FAILed or could not look against py before this
session now PASS: `connectivity.connect_authenticate_bad_signature`,
`connectivity.connect_authenticate_identity_mismatch`, and — against a peer started with
`--relay-store-retention-ms` — both `relay_store_bounds` rows. The two v1.3 `type_system` relay
WARNs are gone; the remaining 14 W is the standing baseline.

**Two runs preceded that number and neither is citable — recorded because the verdict is not
the measurement.** Run A scored `PASS 1` at **4 checks**: a `validate-complete.sh rust` started
by another session was live on the host, which the standing pre-flight (`ps aux | grep
validate-complete`) would have caught and did not, because it was run *before* the other
session's began. Run B, immediately after that run drained, died mid-pass-1 — the peer dropped
`4836/10000` requests in `concurrency.t2_1_sustained_load` and then stopped accepting, taking
every subsequent category with it (~200 rows at `0s` elapsed, which is the signature of a dead
peer rather than of a conformance failure). **Run C is the green one above, and the crash did
not reproduce**: driven in isolation against a fresh container, `concurrency` is `6/6 PASS`
including `t2_1`. So the honest statement is that the gate is green and that one run in three
on a host under heavy concurrent load killed the peer under sustained load — *not* that the
sustained-load path is sound. The distinguishing evidence has not been gathered, and the two
claims ("not my diff" and "not the peer") are separate: t2_1 drives `tree.get`, which nothing
in this session's diff is on.

**Both units core-go routed on 2026-09-01 are closed (§4.7 and RELAY v1.3).**

- **§4.7 connect-error rows (G-28/FM-1g).** go's probe family measured rows 7 and 8 — an
  invalid authenticate signature, and a `peer_id` not derived from its `public_key` — as
  `400 bad_request` here. Confirmed against our own tree before acting, and the cause was
  the one FM-1d had already exposed one function up: the raises carried a message only, and
  `ConnectError` defaults `code` to `bad_request`. Reading the whole table against the
  function found **four more rows no probe drove**: row 6's *mismatch* arm (FM-1 fixed only
  its pre-hello arm), row 8's *second* named input (`hello`/`authenticate` peer_id
  disagreement), §4.6 step 2's *absent*-signature arm, and row 10, whose code
  `connection_sequence_error` this peer emitted for neither of the row's two inputs. All now
  carry the `(status, code)` pair. Row 10's status is the table's 400 with the contest stated
  inline — go emits 409 and routed it as spec-issue `2026-09-01-b`; only the status is in
  question, and `bad_request` was in no row at all.
- **RELAY v1.3 `[RL-P]`** — D4 (§8.1 retention ceiling: clamps, never refuses, with the null
  arm stated), D5 (§8.2: `storage_full`/507, no eviction, dedup-stable), D7 (§3.1
  `forward-request.expires_at` honored on the §6.2.1 fallback, clamped, never extended), §4.1
  publication of the enforced bounds — **and the advertise is now signed**, which §4.1
  requires and a test *named* `test_advertise_publishes_signed_entity` had been asserting only
  the bound path for. `storage_full` did not exist in this tree at all before this pass, which
  is a step past go's and rust's dead constant. Operator knobs
  `--relay-store-retention-ms` / `--relay-max-storage-bytes`, named to match the Go peer's
  exactly so peer-manager can arm us by name.

**Two findings routed back, both from building rather than from reading.** `SA-PY-30` —
`forward-request.expires_at` is dropped at every intermediate hop, in both implementations
that have D7, so on `A→B→C→D` the deadline dies at `B` and `C`'s fallback stores unbounded;
that is §3.1's *"MUST NOT extend a deadline the originator set"* reached by omission, and
neither seat's no-extend test catches it because both drive the single-hop shape. And a gap in
our own landing that only the cross-impl run could see: the v1.3 **type definitions** were not
updated with the behaviour, so `type_system_relay_forward_request_match` WARNed
*"optional locally, missing remotely"* — a peer type-checking against our published
`system/type` would have rejected a request we ourselves send.

**The previous number was `1613 · 1598 P · 15 W · 0 F · 0 S @ core-go `50f2140`` (2026-09-01)** —
all six `validate-complete.sh` passes exit 0 against a committed tree: pass 1b
(core profile) `756 · 641 P · 12 W · 0 F · 103 S`, pass 2 `55/55`, pass 3 `32/32`, substitute
`8/8`, pass 0/0b static `63 PASS · 0 FAIL`. The 15 W is the standing baseline (it includes
`concurrency.t1_1_concurrent_demux`, a timing-sensitive informational check that flaps). Both
of the cohort's new checks PASS: `authz.dispatch_inbound_foreign_namespace_refused` and
`connectivity.connect_prehello_authenticate`, each of which was FAIL against py before this
session. No concurrent validator run and no leftover peer on the harness ports — pre-flight
checked, and this run reaped its own containers.

**Two relayed wire fixes landed, and the relay was wrong about one of the remedies
(2026-09-01).** `entity-core-go` routed PD-1h and FM-1d after arch folded PD-1 at protocol
`0.8.2.2` and corrected it at `0.8.2.3`.

- **PD-1h — an inbound EXECUTE naming a non-local peer is now `400 invalid_request`.**
  §1.4 requires the refusal at canonicalization and §6.5 step 3 makes it a *gate*,
  not an ordering preference. Reproduced here before fixing, independently of the relay: under
  a grant whose `peers` scope covered the named peer we answered **200**, having executed our
  own `system/tree` handler under someone else's address; under a narrower grant we answered
  403, which is the right refusal from the wrong layer and is exactly the shape §6.5 step 3
  forbids. The gate reads the **handler** uri only — a foreign `resource.targets` entry under a
  local handler uri is the §1.4 universal-address-space slot and stays conformant.
- **FM-1d — a pre-hello `authenticate` is `401 invalid_nonce`**, where it was
  `400 bad_request`. **The relayed remedy was insufficient and would have read as fixed.** It
  said to set `code="invalid_nonce"` on the raise, *"it carries a 401"*. In this tree it does
  not: the wire boundary called `ExecuteResponse.bad_request(..., code=…)`, which hardcodes
  status 400, so applying the relay verbatim yields `400 invalid_nonce` — a pair in no §4.7 row
  either, on the one surface whose entire defect was a pair in no §4.7 row. The boundary now
  emits the (status, code) **pair**; §4.7 is a table of triples and three of its ten rows are
  401. Mutation-verified in both halves — status-only and code-only each redden the headline
  rows.
- **The default handler self-grant drops `peers`**, per §6.2's shape pinned
  normatively at `0.8.2.3`. Split out of `create_full_access_grant`, which was carrying three
  different authorities behind one name; the two that legitimately reach across peers keep
  their wildcard.

**And the ruling that pinned that shape argues from an enforcement point no shipping peer has
— filed as SA-PY-29.** §6.2 justifies omitting `peers` with *"a default-scope handler
consequently **cannot** dispatch at a foreign peer."* That is a claim about where a check runs,
and here it runs nowhere: inbound, PD-1h now refuses before `check_permission`; in-process,
`_dispatch_local_execute` returns at `_remote_execute` **before** `_resolve_for_dispatch`, and
`target_peer` is computed below that return, so the only value that can reach the check is the
local peer. Measured: a handler holding exactly the ruled grant, sub-dispatching at
`entity://{foreign}/system/tree`, gets **502 "No live transport profile"** — the peer went
looking for a *route*, i.e. it had already decided the dispatch was permitted. `entity-core-go`
measured the identical structure in their own tree and said so first (spec-issue
`2026-08-23-a`), asking for a vector that reaches the ceiling with a cross-peer uri; `0.8.2.3`
delivered the ruling and not the vector. Filed rather than fixed — inventing the check would
refuse a sub-dispatch go permits, manufacturing a cross-impl divergence out of a spec gap, and
would silently re-ceiling every cross-peer handler in the tree. Pinned as behaviour by rows
that **fail when the enforcement point lands**, each carrying its retirement condition.

**PD-1h also retired a seam two of our own tests were standing on.** `test_authz_peers_dimension`'s
over-the-wire rows asserted `403` from §5.2 Dimension 4; post-gate that answer is `400`, and a
403 there is now a *failure* because it would mean the refusal came from authorization after
resolving the local handler. The rows were re-pointed rather than deleted: they still
discriminate the gate, including on a request the grant would have permitted — which is the
case a peer with only an authorization path gets wrong.

**The leaked peers were ours, and the fix was never "be more careful" (2026-08-22).**
Five entries in `AGENTS.md` describe tripping over a leftover peer on a fixed port; every
one of them ends in a *detection* rule, because from the tripping side the leftover is
someone else's artifact. Measured from the creating side, `cmd_start` ended in a bare
`await peer.serve_forever()` and installed **no signal handlers at all**, so (a) a peer
started by hand ran until something signalled it, and an agent on this host cannot signal
anything, and (b) `ENTRYPOINT ["entity-core"]` makes the peer **PID 1**, where the kernel
discards an unhandled SIGTERM rather than applying its default disposition — `podman stop`
paid its full timeout and SIGKILLed, every time. The `except KeyboardInterrupt` arm that
looked like the shutdown path never ran either (measured pre-fix exit was `-2`, not `0`).
Landed: `--max-lifetime` defaulted from `$ENTITY_PEER_MAX_LIFETIME` (`d1bf909`), SIGTERM/
SIGINT handling (`e98d270`), and — from a flaw in that same change — a `serve_forever()`
crash is re-raised rather than parked by `asyncio.wait` and silently exited 0 (`3d09f02`).
Five mutations, each RED on exactly the predicted rows.

**The interop suite did not fail, it hung — and had for as long as a foreign container held
9000.** `AGENTS.md` records "a liveness probe that tests for a socket rather than for a peer"
as a ratified lesson, but only one module was ever written to it; five others each carried
their own socket probe. With an unrelated Selenium container on 9000 the probe saw a
listener, the skip did not fire, and pytest blocked in `ep_poll` **forever** against a server
that will never speak this protocol. One shared `tests/interop/peer_liveness.py`, all five
converted (`a56008a`): handshake and remote peer id, bounded by a timeout. `tests/interop/`
now finishes in 30s.

**The headline cross-impl row had never passed in visible history** (`85c75be`).
`PINNED_ROOT_HASH` shipped as the byte ladder `0xc0..0xdf` — a stub nobody filled — and read
green everywhere because it `skipif`s without the Go toolchain. It is now filled with the
signature-verified value Go's published root carries (`af1c9f6b…`, measured identical across
three separate fixture publications). This reverses yesterday's "not derivable, route it"
call on evidence: the value is not ours to produce — `fetch_verified_root()` reads it from
inside Go's signed `published-root` entity, so a wrong value would have to be signed by the
publisher's key. go's own consumer pins nothing here and only prints the root, so ours is
the stricter check. The placeholder detector lives in `tests/unit/` with **no** `skipif`,
because needing Go is precisely what hid this.

**Release gate green, and the first measurement of it was void.** Run 1 reported 301 failures
with the peer dying mid `t2_1_sustained_load`; a full **rust** `validate-complete.sh` was
running concurrently on the same box, which our own rule says makes neither result citable.
Re-measured on a quiet host: `1611 · 1596 P · 15 W · 0 F · 0 S @ core-go 0709688`, all six
passes exit 0, `t2_1` PASS at 40.9s. The numbers are recorded across both runs rather than
the verdict of the one that was green.

**The eval-limit ruling said py already complied, and py did not (2026-08-22).** Arch ruled the
§8 carve-out (`PROPOSAL-COMPUTE-CLOSURE-RESULT-POSITIONS` §§8–10, routed as `ROUTING-2026-08-21-h`)
and its opening premise names what each seat does: *"rust and py … **contain** `depth_exceeded`."*
§5.3 concludes *"Nothing owed"*, and core-go relayed it as *"C-14 — you were right."* **We
short-circuited all three limit codes** (`_EVAL_LIMIT_CODES` at `f09ae70`), and our own SA-PY-25 says
so in its second paragraph — arch read that filing's argument about the *discriminator* as a position
on the *outcome*. Landed at `cca75fd`: the set is `{budget_exhausted, cascade_limit}` — the two
counters §5.1 does **not** restore on unwind — and `depth_exceeded` contains like any other error,
because `depth` *is* restored and is therefore element-local. Five rows, each mutation-verified RED
beforehand, plus the one that would have caught this unaided: **assert the property the ruling
reasons from** (`depth` restored on unwind), on the budget object, driven bare so it is orthogonal to
the carve-out it is not about.

**A wrong premise in the *flattering* direction produces no task at all** — that is why this sat
green at three seats. The other shapes of this law (wrong about our architecture, our coverage, our
version) all fail loudly the moment you open the tree. Ratcheted into `AGENTS.md`.

**D8 is landed and had a second site nobody named.** §7.1's `walk` is now recursive **by rule**
(`b3a595d`) rather than correct by enumeration of today's grammar. Arch measured `_walk_deps`;
`_audit_walk` carried a hand-rolled copy of the same four cases, and there the consequence is worse —
a `compute/apply` nested past the enumerated shapes is never reached, so its **install-time
capability/resource check and the F5 structural error never run** and the subgraph installs clean.
Both walkers now share one traversal. Rows (a)/(b) — go's two wire checks — passed here *before* the
fix, which is the point: the discriminating rows are the ones at nesting the grammar cannot express,
and no boundary-hash vector can see them.

**Writing clause 3's grep found two defects in clause 3 (SA-PY-27).** `compute/construct.fields` is a
**third** `{map_of: system/hash}` reference container the enumeration of two omits; and
`compute/let.bindings` is declared `{array_of: primitive/any}`, so the grep **cannot match the one
shape D8 exists because of.** Our conformance does not depend on either half — clause 1's prose
`[MUST]` is implemented as a real recursive traversal — and the blind spot is pinned as a row rather
than worked around.

**The compute cross-bless is LOCKED, 362/362 byte-identical go↔py**, wire corpus
`333de571b27c513c` at go `e777412`, both peers driven over the wire this session (C-18 discharged).
**Our first run reported one divergence and it was our comparison, not the peers:** py's *wire*
emission against go's *in-process* one. `peeremit.go` sends a scalar operations budget and **there is
no wire field for `depth`**, so CV-9a — whose answer is a function of depth — answers `[1, E, 1]` on
route A and `[1, 60, 1]` on route B. Localized by measurement: py in-process at the vector's real
budget produces `00289092…2017f`, go's in-process boundary byte for byte, now pinned in-tree as an
oracle constant. **The half worth flagging past the green:** over the wire CV-9a raises no error at
all, so on the route both siblings use to cross-bless, *the vector authored for the depth ruling
locks green while exercising nothing about it.* Routed to core-go as a harness fix; nothing owed at
py or rust.

**D3's window is closed.** py landed it first and carried the deliberate `1F`; go landed at
`0e1f604`; **rust landed at `69998ac`**, which is arch §9 clause 4 satisfied. `type_system` measures
**436 P · 10 W · 0 F** against py this session — the transient FAIL is gone.

**C-12** needed nothing: `store`'s `path` is absent from `_CONTAINED_ARGS`, so it short-circuits at
the arg loop, and `TestStorePathIsConsumed` has checked it since `0b2d946` with a `type_mismatch`
control.

**The citable number is `1611 · 1597 P · 14 W · 0 F · 0 S @ core-go `e777412`` (2026-08-22)** —
`validate-complete.sh python` **exit 0, all six passes**, from the committed tree. The total rose
1609 → 1611 with go's two D8 wire checks, and **the `1 F` is gone**: it was the D3 transition, and
rust closed the window. `make test` / the full suite is **4035 pass · 2 fail**, both of them the
`PINNED_ROOT_HASH` placeholder routed to core-go 2026-08-21 and still unfilled at `e777412`.

**Two measurement notes, because a number is only as good as what it did not run.**
*(i)* The **first** `validate-complete.sh` run this session was `1591 P · 6 F`, and all six were
`peer_issued` reporting `bind: address already in use` on **`127.0.0.1:9401` — a peer this session
started itself**, which the fixture registry binds by default. Re-measured with `PI_PORT=9411`
rather than attributed: 0 F. Fourth instance of *a validator failure on a fixed port is a leftover
peer until proven otherwise*, and the first where the leftover was ours **and still running** — the
harness blocks agents from killing processes, so the fix was the environment override, not a kill.
*(ii)* **`tests/interop/` did not run**: `127.0.0.1:9000` is held by an unrelated Selenium container
on this host, so `rust_peer_available` sees a listener, does not skip, and the suite hangs
mid-handshake. That is the documented third instance, and the suite is reported **unrun**, not green.

---

**C-8's closure-result positions are landed, and `fold` went the other way at core-go
(2026-08-21).** Arch ruled `map`/`filter`/`fold`'s closure-result positions (`172589e`), replacing
v3.26's *"exactly three contained positions"* with the rule that generates it: **a position CONTAINS
when the primitive places the value without reading it, and CONSUMES when it reads it to decide.**
Landed at `0b2d946`: `map`'s output element contains (§1.5's NaN model is element-wise, so
`map(f,[1,0,2])` is `[a,E,c]` and not one `E`); `fold`'s accumulator contains and `initial` joins the
contained-args table, so **a closure that ignores its accumulator recovers**; `filter` stays consumed
(already correct); and **D3** — `concat-args.collections` is one scalar hash, because §7.1's reactive
walk descends only on *scalar* `system/hash` fields and the declared array shape leaves every
`lookup/tree` inside every `concat` sub-collection unregistered.

**The nothing-broke was the finding:** changing `map` and `fold` broke **zero** of 3998 tests. The
suite *and* a 352-vector corpus cross-blessed byte-identical three ways had never put an error in a
closure-result position.

**Four divergences confirmed on the wire against go `9ad0110`** (`c3f9b87`), with the identical rows
**12/12 green against a py peer in the same session**: `fold` short-circuits an accumulator the
ruling makes contained (go reads arch's word *"propagates"* as *abort*; arch's D2 lists *"fold's
final accumulator"* in the contained set of five); `fold`'s `initial` short-circuits; a **value-form**
`budget_exhausted` is contained on go and propagated here, because go's eval-limit carve-out sits on
its *minted* arm only — the §2.4 provenance asymmetry that same ruling closed, re-opened three codes
wide; and **§8.2 canonical arg order**, `coll_error` vs `idx_error`, which became measurable the
moment go fixed `resolveCollection` (`ded9ea0`) and discharged the retirement condition our `skip`
carried in writing.

**The corpus locked anyway, and stating both facts together is the point.** Route B at **358
vectors** (wire corpus `b7e5b023…`, in-proc frozen `ffb6e354…`) cross-blesses **LOCKED, 358/358
byte-identical go↔py** at exactly the commits where those four rows disagree — go's CV-8c seeds
`fold`'s *position* and not its *discriminator* (one element, closure returns the error: both
readings answer the same), so the vector cannot see the divergence. Arch's CV-8**d** is the shape,
and it was not in the set.

**The citable number is `1609 · 1594 P · 14 W · 1 F · 0 S @ core-go `9ad0110`` (2026-08-21)** —
passes 0/0b/1b/2/3 exit 0, pass 1 exit 1; `make test` **exit 0, 4024 pass / 0 fail / 48 skip**.
**The 1 F is ours and deliberate:** `type_system_compute_concat_args_match` fails because py landed
D3 and go's served declaration is still the pre-ruling `array_of(system/hash)`. It is
declaration-only — nothing on the wire moves — and it retires when go lands the same one-line edit.
Two SAs filed: **SA-PY-25** (an evaluation limit has no representation of its own, so both seats'
carve-outs discriminate on the wrong thing in opposite ways) and **SA-PY-26** (none of C-8's four
deltas are in `EXTENSION-COMPUTE.md`; the file is v3.26 and §3.5 still ships the sentence the ruling
contradicts).

---

**COMPUTE v3.24 → v3.26 is landed, and the routed baseline was three versions off (2026-08-21).**
core-go routed `2026-08-21-a` — `-f` (v3.26's contained-`compute/error` boundary form) and `-g`
(content-URL full wire form) — saying *"rust and py are not yet on v3.26."* True, and it hid the
state: **py was on v3.23.** v3.24 and v3.25 were never routed here, so §3.5's three contained
positions (`assoc`'s `value`, `concat`'s elements, `group-by`'s `members`) **did not exist to carve
out**. Proved before acting (`git log --all -S assoc -- packages/` is empty), and built all three
versions rather than the carve-out alone — a carve-out with no site is a green diff that unblocks
nothing. **A wrong claim about our version fails silently and in the flattering direction**, unlike
the shape/coverage claims this rule was earned on.

`-g` needed no behaviour change at all: `build_content_url` and the serve route (`validate_hash`,
F-PY-13) were already format-relative, and there was no hardcoded-66 gate to remove. What was owed
was teeth, including the row §6.5.3 names by hand and we lacked — a **98-char hex claiming `00`**,
which is exactly what the natural `len in (66, 98)` "fix" accepts.

Two pre-existing holes surfaced that the ruling never mentions, both made routine by v3.24:
`_materialize_bare` had **no array branch**, and **scope capture had the same hole one branch over**,
so `let g = group-by(…) in map(g, fn)` killed the handler task on the CBOR encoder.

**The citable number is `1609 · 1594 P · 15 W · 0 F · 0 S @ core-go `f14cc2c`` (2026-08-21)** —
`validate-complete.sh python` **exit 0, all six passes**, from the committed tree; `make test`
**3998 pass / 0 fail / 43 skip**. **The validator carries no v3.24+ compute checks**, so `-f` is
*not* verified by it —
saying so because "exit 0" would otherwise be read as covering it. What does verify it is the
**compute-corpus cross-bless, route B**: wire corpus `048e67aefc5ecd58` (352 vectors) driven over the
wire against a live py peer and cross-blessed against go's emission → **LOCKED, every vector
byte-identical**, 6 advisory message-text differences only. **That is the C-5 go↔py leg, including
CV-4a and CV-5**, which had never been three-way'd.

**Three findings routed back** (`ROUTING-2026-08-21-…`): go answers `type_mismatch` where §7.2
requires a short-circuit for an error-valued **collection** operand, at **three** call sites
(`concat`, `assoc`, `group-by` — `resolveCollection` uses `Evaluate` where `evalOperand` is
required), measured on the wire with three discriminating controls and **all six rows passing against
a py peer**; a §8.2 canonical-arg-order divergence that is **predicted and currently unmeasurable**
because the first defect masks it, carried as a `skip` with a written un-skip condition rather than
an `xfail`; and a py-side gate that has **never passed** —
`test_cross_impl_publish_fetch.py`'s `PINNED_ROOT_HASH` is the placeholder byte sequence
`0xc0..0xdf`, green on ordinary runners only because it `skipif`s when the Go toolchain is absent.
**A source reading gave the site; only the trace gave the extent** — two of the three call sites came
from running it, and go's own 352-vector corpus cross-blesses LOCKED because none of these
configurations is in it.

**REGISTRY v1.19 is landed, and the conjunction we took was still an under-refusal (2026-08-20).**
Arch ruled both of our routed registry items at **v1.19** (arch `9cffb14`/`b254845`), and
`COHORT-OPEN-ITEMS` §0a makes them two of the five rows that close the **registry v1 release line**.
Landed at `1d0f20c`: **R-15** — §4.1b's broad classifier rewritten to the ruled four-rule form
(NARROW iff no `*` · a literal `@` · the literal head before the first `*` ends in `:` · it ends in
an **enumerated** typed suffix, §4.1b.1 = exactly `.eth`); and **R-16** — `set-resolver-config` now
diffs `pinned_bindings` and requires `system/capability/registry-pin` on a change, `403
not_entitled` and nothing written otherwise, checked **before** the disclosure filter because an
authorization verdict and a policy verdict are different kinds. R-11 row 7's five classifier
patterns are driven on the write surface here; **row 8 stays off the wire**, concurring with go's
spec-issue `2026-08-20-a` — §5 names `registry-pin` descriptively and fixes no *encoding*, so a
shared harness minting one seat's cap would answer `403` to a **conformant** peer, a false red
manufactured by the vector. We match go's `pin-bindings` operation-axis encoding, which is
**matching, not converging**.

**SA-PY-23 closes, and closes against us — the part worth reading.** We filed it claiming *"this one
has no bug in it"*: two sound classifiers, enumerate the rows they disagree on, take the
**conjunction**, file the ambiguity. Every step was right and **the conclusion was still an
under-refusal**, because both seats shared a clause the ruling refuses — *"any literal at all" is
not the line*, so `*.lab` handed every dotted bare name a user typed to a third party while reading
as scoped. *A conjunction bounds the disagreement, not the error; the rows the readings agree on are
exactly the rows nobody re-examines.* **SA-PY-24 closes in our shape** (option 1, verbatim) — the
filing's no-local-fix call held for one day and was right, and its escalation row survives into the
gate class unchanged. Four mutations, all caught. Full detail:
`ROUTING-2026-08-20-registry-v1-19-is-landed-…`.

**R-27 is ruled and row 8 is green on the wire (2026-08-20 b).** Arch ruled go's spec-issue
`2026-08-20-a` the same day (`08841d8`): pin authority is authority over the **non-dispatchable**
operation `pin-bindings`, Option 1. Our `_OP_PIN_BINDINGS` already matched — **and the derivation is
not ours and is stronger**: arch reads it off **V7** (a grant scopes on path-scope and id-scope only,
and the path axis is *explicitly non-portable*, so the operation name is the **sole portable**
discriminator), where ours was *"a resource split discriminates nothing **here**."* **All four
clauses were already true here**, which is a coverage finding rather than work avoided — the normal
forcing function for a test is a behaviour change, so a ruling that demands none leaves the surface
exactly as untested as it was before it became normative. Pinned at `fcdc168`, four rows,
each mutation-verified: dispatchability, byte-identity-without-field-drop, ordering, and **ordering's
*reason***. Clause 4 was arch's flagged open question at this seat: we had the right code for a
weaker reason — the ruling's is an **information-disclosure control** (§4.3's refusal is deliberately
verbose, so validating first hands a config-shaped disclosure to a caller with no authority to change
anything), so the row asserts the **response body**, not the status. The byte-identity row exists
because `entity-core-rust` found a live **fail-open in `entity-core-go`** (`f44ed4d`, a typed-struct
decode dropping §4.2 forward-compat keys); arch records that py has no field-drop, and **we verified
that claim about us rather than accepting it.** Full detail: `ROUTING-2026-08-20-…` §6.

**The citable number is `1601 · 1586 P · 15 W · 0 F · 0 S @ core-go `d697b9a`` (2026-08-20 b)** —
the full armed `validate-complete.sh python` from the **clean committed tree** at `25c3c96`, **exit
0, all six passes**: pass 1b `747 · 632 P · 12 W · 0 F · 103 S`, pass 2 `55/55`, pass 3 `32/32`,
substitute `8/8`, **`registry` `18/18`** — now including **row 8 on the wire**, so the §4.3 pin-delta
is cross-impl green under the ruled `pin-bindings` encoding rather than in-tree only.

> **Open, and not written off: `concurrency.t2_1_sustained_load` is marginal here.** Four runs:
> `30.7s → PASS` · `36.7s → PASS` · `44.0s → FAIL 4.1x` · `56.6s → FAIL 4.2x`, against a **4.0x**
> ceiling, with near-identical failing windows (first-window ~39 ms, last ~161–164 ms) and pass 1b
> green every time. **py sits at 4.0–4.2x and crosses about half the time.** Host-side versus a real
> sustained-load degradation is **not established**, and the earlier report of *"host load"* rested on
> one confirming re-run — corrected. t2_1 drives `tree.get` on a hot path, so no registry diff is on
> it; that half is provable and the other half is not. Not on the release line; owed a look here, and
> the ceiling's tightness is `entity-core-go`'s as oracle author.

*(superseded — the run below predates R-27 and row 8)* **The citable number is
`1601 · 1586 P · 15 W · 0 F · 0 S @ core-go `a7a9493`` (2026-08-20)** — the
full armed `validate-complete.sh python`, **exit 0, all six passes**, measured from the committed
tree at `b4c4881`: pass 1b (`--profile core`) `747 · 632 P · 12 W · 0 F · 103 S`, pass 2 `55/55`,
pass 3 `32/32`, substitute `8/8`, and **`registry` `18/18`** — with
**`registry.v15_dispatch_config_refused` PASS**, i.e. R-11 **row 7** on the wire, so R-15 is
confirmed **cross-impl** and not merely in-tree. Last session's one FAIL is gone: the
`set-resolver-config-request.config` type-ref divergence was go's, as we routed, and go fixed it at
`857a348`. **The first attempt at this run exited 1 on `concurrency.t2_1_sustained_load`** — a
latency-ratio threshold (4.1x against a 4.0x ceiling) that **passed in pass 1b of the same run** and
passes on a quiet host; host load, not this diff, and recorded rather than quietly re-run. Local:
`3931 passed · 31 skipped · 1 F`, the one failure being `tests/interop/test_connect_to_rust_peer`
dialing a fixed `127.0.0.1:9000` held by unrelated Selenium containers — the fixed-port
anti-pattern's fourth occurrence.

**§4.3 is built, the load-time normalizer is gone, and the new operation absorbed a capability
nobody meant it to (2026-08-19 c).** Arch ruled SA-PY-21 Q1/Q2 and SA-PY-22 as one model (REGISTRY
**v1.17/v1.18**): the §4.1 step 2 privacy MUST is **kind-scoped** and binds the **write**, not the
load. Landed at `7488ee3` — `set-resolver-config` / `get-resolver-config` with whole-config
validation, no partial application, and `acknowledge_name_disclosure` as a **parameter of the
operation** (a field would be writable by whoever writes the bytes); the load-time normalizer
**deleted**, replaced by a diagnostic that never normalizes and never refuses to start. Q1 went
against our implementation and our filed argument was recorded as *not* the justification — both
worth reading in `SPEC-AMBIGUITIES`. Three new SAs: **SA-PY-23** (the "unscoped name" classifier is
undefined and we and go already differ on `*.*`; we took the conservative conjunction),
**SA-PY-24** (§4.3 writes `pinned_bindings`, which §5 gives its own capability — and a pin
short-circuits §4.1 step 1 ahead of both the disclosure filter *and* the ceiling), and the type-ref
divergence in the gate below. Full detail: `ROUTING-2026-08-19-c-…`.

**The citable number is `1601 · 1586 P · 14 W · 1 F · 0 S @ core-go `5655494`` (2026-08-19 c)**,
armed `validate-complete.sh python` from the committed tree at `7488ee3`: pass 1b (`--profile
core`) `747 · 632 P · 12 W · 0 F · 103 S`, pass 2 `55/55`, pass 3 `32/32`, substitute `8/8`, and
**`registry 18/18`** — go's two new checks (`v15_dispatch_config_refused`,
`v16_ttl_ceiling_reread`) both PASS on the first run, so the §4.3 wire shape agreed across two
independent implementations without either adjusting. **The one FAIL is a type-ref divergence we
believe is go's:** `set-resolver-config-request.config` is `system/registry/resolver-config` here
(§4.3's own table) and `core/entity` there (a reflection artifact of `entity.Entity`) — the
identical question was ruled *precise* for `EXTENSION-SUBSTITUTE` §2.3's `entry`, where go had
loosened the same way. Routed, not worked around; one line to withdraw if arch rules otherwise.
Local suite `3903 passed`, `tests/interop` excluded — a foreign container on this host holds the
fixed port 9000 and the handshake now **hangs** rather than failing.

**The resolver ceiling's sticky arm is closed, and the privacy MUST turns out to have one
implementer (2026-08-19 b).** `REG-TTL-RESOLVER-CEILING-1` row (d) — a sticky binding takes the
ceiling as its lifetime — failed against a **3820-test-green** tree when core-go ran the armed gate
(`v4c_ttl_resolver_ceiling`). `min(binding.ttl, local_max)` has no arm for a null `ttl`, and the
guard that makes `min` type-safe applied the control **only where a bound already existed**, which
is the control inverted. Fixed at `bf9e43d` as `_effective_lifetime` — three arms, one function,
both call sites (the expiry verdict and the surfaced `ttl`) — with all four vector rows plus two the
wire vector cannot reach: the sticky arm's *teeth* (a sticky binding aged past the ceiling stops
resolving; go's probe reads the response, not the verdict) and read-at-resolution (one process,
three configs). **SA-PY-15 closes** — ruled v1.16 at our site, verbatim. Filed **SA-PY-22**: an
exhaustive named search finds **no production implementation of §4.1 step 2's privacy MUST in go
`ca53e2a` or rust `e6fb500`**, and no `REG-DISPATCH-CATCHALL-LOCAL-1` in the harness — so the seat
that filed SA-PY-21 is the only seat its answer binds. Full detail, including the argument *against*
our own Q1 reading: `ROUTING-2026-08-19-b-…`.

**The citable number is `1597 · 1582 P · 15 W · 0 F · 0 S @ core-go `ca53e2a`` (2026-08-19 b)** —
the full armed `validate-complete.sh python`, **exit 0**, measured from the committed tree at
`bf9e43d`: pass 1b (`--profile core`) `745 · 630 P · 12 W · 0 F · 103 S`, pass 2 `55/55`, pass 3
`32/32`, substitute `8/8`, `registry 16/16/0/0`. Local suite `3899 · 1 F`, the one failure being
`tests/interop/test_connect_to_rust_peer` dialing a fixed `127.0.0.1:9000` held by an unrelated
container on this host — the third instance of the fixed-port anti-pattern, now in `AGENTS.md`.

**Both registry rulings are landed and the widened MUST is built (2026-08-19).** REGISTRY
**1.14** (§4.1 step 2's filter) and **1.15** (one name matcher per registry) closed
`SA-PY-17` and `SA-PY-14` — *neither owed a behaviour change here*, because `c74f95e` and
`c65bfe2` had already landed both before arch read us. What **was** owed: v1.14's privacy MUST,
restated at the width of the configuration rather than the catch-all row, is now normalized at
load (`1cb7c01`) — two doors, exact classification, mutation-checked. And the coverage the
ruling exposed: `name_constraints` was correct and **untested**, because its only fixture used
the spec's own `*.lab` example, which discriminates nothing (`2890f47`). Filed `SA-PY-21` (the
widened MUST's scope, and an operator `MAY` no field can express) and corrected arch on
`SA-PY-15`, which `ROUTING-2026-08-19-c` §3's *"the board is closed"* passed over — it was
dropped in handling, not decided. Full detail:
`ROUTING-2026-08-19-the-two-registry-rulings-are-landed-…`.

**The citable number is `1595 · 1581 P · 14 W · 0 F · 0 S @ core-go `7671f06`` (2026-08-19)** —
the real `validate-complete.sh python`, all six passes exit 0, measured from a clean committed
tree; pass 2 `55/55`, pass 3 `registry_issuer` **32/32** (reproducing core-go's own measurement
of this peer on the *new* tree, so `name_constraints_grammar` is green after these commits) and
`registry` `14/14`. The 14 W are the known py baseline, none new.

**`SDK-OPERATIONS` §16.1's MUST list is complete (2026-08-18 f).** The last row, §11.6
`register_handler`, is built (`447a8e0`): the four §11.6.1 paired writes in order, the
collision check on both sides, §11.6.2's handle (idempotent close, `async with`, no finalizer),
§11.6.4 compensation with types exempt, and §12.5's four code strings as constants. Six
mutations run against it. §11.6.9 service-owning handlers is deliberately unbuilt — §16.1 does
not name it and publishing its type definitions with no producer would manufacture a
type-census divergence. Three SAs came out of building it (SA-PY-18/-19/-20), all found by
building rather than reading; SA-PY-20 changed the code, because §11.6.1 step 3's conditional
grant produces a handler V7 §6.2 will not dispatch to.

**And we corrected our own §4.1 filing the same day (`c74f95e`).** SA-PY-17 was filed as a
two-way split; §4.1 step 2 has **two edge cases** and `-f` argued only the first. Case A (a
kind named in no entry, when another matches) was a real privacy hole — §4.1a's catch-all MUST
is evadable by omitting a row otherwise. Case B (a kind named by an entry, when nothing
matches) flipped in the same commit on that argument and was never argued for; it is now
excluded too. We exclude in **both**, which is the conjunction of go's and rust's exclusions
rather than either seat's position. core-go has since **pulled** the oracle that started this
(`8d2f5ad`) because it discriminated on the unruled filter question rather than the ruled
grammar — and the lesson we ratcheted is the mirror image of theirs: **a failing oracle is
evidence that something is wrong, never evidence about what is right.** Full detail:
`ROUTING-2026-08-18-g-…`.

**The consolidated core-peer worklist is closed (2026-08-18 e).** `ROUTING-2026-08-18-o` §4 as
amended by `-q` §3 — six rows, all landed and mutation-checked: REGISTRY **v1.13** direct (the
renew cascade + terminal `403`, `max_ttl` REQUIRED on a live policy, register/renew clamp, and
the resolver-side ceiling that is the half protecting the consumer) at `c65bfe2`;
`REG-DISPATCH-GRAMMAR-1`'s closed name matcher at `c65bfe2`; **TYPE §4.6** onto core §5.4 at
`1b8224a`; **REVISION**'s four-key specificity total order + §4.4.18 **V7** at `7e56047`;
**HISTORY §6.2** key 3 at `af50d55`; and §4.1a rows 2/6, a no-op because we ship no default
dispatch list. Both SAs filed yesterday came back **ruled in our favour** (SA-PY-12 at arch
`86d6b20`, SA-PY-13 as the whole renew-cascade arc).

*(Superseded 2026-08-19 — see the number above.)* **`1595 · 1580 P · 15 W · 0 F · 0 S @ core-go
`6ae71c4``** — one check fewer because core-go withdrew `v15_dispatch_grammar`, and one warning
more because
`concurrency.t1_1_concurrent_demux` is a timing-sensitive informational check that flaps.
Superseding `1596 · 1582 P · 14 W · 0 F · 0 S @ core-go `7747602``, which was — the real
`validate-complete.sh`, all six passes exit 0, pass 2 `55/55` and pass 3 `31/31` (up from 28;
core-go's three new TTL vectors pass on their first run against this peer).

**The finding worth reading is SA-PY-17.** core-go's new `registry.v15_dispatch_grammar` failed
against a 3828-test-green tree, and the failing row was not about the grammar: §4.1 step 2's
dispatch filter narrows **per name** (union of the matching entries' kinds) and we implemented
**per backend** (a kind named in no entry is always consulted), which is what step 2's own
clarifying sentence says. The two agree on every configuration where the narrowed backend is in
the chain — every fixture here. Ours made §4.1a's catch-all **MUST** inert: a name-transmitting
backend simply left *out* of the list was consulted for every name, a larger disclosure than
the one the MUST forbids. Adopted per-name on that argument. Four SAs filed today (SA-PY-14
`name_constraints`' undefined glob · SA-PY-15 the resolver ceiling's missing site · SA-PY-16
HISTORY §6.2's unreachable worked pair · SA-PY-17). Full detail:
`HANDOFF-2026-08-18-c-…`; the acknowledge and the matcher census are in
`ROUTING-2026-08-18-f-…`.

The delta against go is **14 W to their 0 W**. Nine are the type-definition cluster, unchanged
and ours to close. The tenth is new and points the other way: `registry/issuer-policy` differs
because go declares `max_ttl` as `primitive/uint?` and we read §6a.9.1's schema block literally
as required — routed for a same-day convergence.

### Superseded — the four owed items landed (2026-08-18 d)
**All four owed items are landed and py is back at the release bar.**
`ROUTING-2026-08-18-i` §3's list is closed: §2.4's four glob forms + §4.4.17 **V6**
(`1bedce3`), registry **D11 + D12** (`224ef5e` — py was the last seat), `log.since` →
`log.start_at` (`1bedce3`), and D1–D5's filtered root verified with D5's missing vector added.
Each is mutation-checked; all three oracle checks that named py now **PASS**.

**The citable number is `1595 · 1582 P · 13 W · 0 F · 0 S @ core-go `18e24c3``** — the real
`validate-complete.sh`, all six passes exit 0, superseding the stale `1594 @ 41ecf0b` below.
go's bar is *zero failures **and** zero skips on passes 1, 2 and 3*; py meets it on all three
(pass 2 `55/55`, pass 3 `28/28`). core-go's fixture blocker is fixed on their side.

The remaining delta against go is **13 W to their 0 W**, and nine of those are one cluster:
py's type definitions diverge from the spec's declared shape (`system/bounds.chain_depth`,
`continuation/join.completion_deadline_ms`, `network/backoff-config.max_attempts`, …), plus
`registry/revoke-request` carrying two fields nothing else declares. `open-type-tolerable`,
hence WARN — but a type definition is content-addressed, so each is a type-hash divergence.
**That cluster is the next work item.** The other four warnings are LOCAL-FILES (a Go-only
extension, an expected scope gap), one SHOULD, and one observed-and-advancing probe.

Two new SAs filed: **SA-PY-12** (§2.3 invokes `glob_match` on merge-config patterns while §2.4
scopes it away from that call site — and we were evaluating it with `fnmatch`, non-conformant
under both readings) and **SA-PY-13** (`renew-request` can still mint the null-ttl binding D11
and D12 forbid; `entity-core-go` has it in the same shape, so left unfixed deliberately).
Full detail: `HANDOFF-2026-08-18-b-…`.

### Superseded — core-go's fixture generator blocked the complete suite (2026-08-18 c)
`validate-complete.sh` aborts at step one, before any peer starts: their `d948b4f` added the
CAP registry F2/D3 refusal of null-ttl peer-issued bindings, and their own `RESOLVE-1`
happy-path fixture still mints one, so the generator's self-verify refuses its own output.
Same shape arch just filed against workbench-go — a new gate landed without the fixture that
feeds it being re-derived. Routed (`ROUTING-2026-08-18-d`). Fallback measurement via
`validate-peers.sh` at core-py `dc8c308` / core-go `8623c76`: **1552 ran · 1504 P · 20 W ·
0 F · 28 S — PARTIAL, 7 surfaces unexercised**, which their own banner says must not be cited
as a conformance number; it supports only the narrow claim that the §2.4 exclude change
regressed nothing. **The citable number stays `1594 · 1579 P · 15 W · 0 F · 0 S @ core-go
41ecf0b`**, pinned and stale by arch's own rule. Good news in the same run:
`continuations.join_target_received` is **PASS** again — we found the granter-frame divergence,
arch ruled it our way, core-go fixed the fixture (`8623c76`), and it is green with both peers
doing the stricter thing.

**Arch ruled all four open questions; two are now code (2026-08-18 b).** `ROUTING-2026-08-18-c`:
**SA-PY-9 yes** (§5.2's check binds every dispatch carrying a resource target — and our
framing was wrong: §5.2 tests the *field*, not the door, so core-go's gap is a **dropped
field**, not a reading split); **SA-PY-10 granter-framed**, our reading adopted whole, so the
WARN against core-go's join fixture is ratified as correct and §5.5a already names the losing
side non-conformant — the proximate cause is `EXTENSION-CONTINUATION` §3.5's worked example,
which taught the fixture the wrong shape; **SA-PY-8 confirmed and larger** — §6.1 contradicts
itself independently of any implementation, and a version's `root` MUST be the
exclude-filtered trie on every path that emits one. **Adopted at `cc73a60`:**
`compute_versioned_bindings` at `commit` (four call sites) *and* the filtered trie as the
auto-version root, O(1) fast path kept — the half that mattered most, because suppressing the
version *entry* for an excluded write never suppressed that path's contribution to the tracked
root, so the exclude did not work at all, one write late. **SA-PY-7 answered back to arch with
evidence:** the two `since` fields are a **behavioral** divergence, not prose —
`fetch(since=v2)` returns `[v3]` and `log(since=v2)` returns `[v2, v1]`, disjoint sets, so it
is a determinism pin. New: **SA-PY-11** — §2.4 names `glob_match` and never defines it, and
the matcher is hash-determining (Go's `path.Match` `*` does not cross `/`; Python's `fnmatch`
does), so the obvious tool in each language produces divergent version roots with no error.
Suite 3686 / 34 skipped. See
`ROUTING-2026-08-18-c-sa-py-7-answered-and-the-glob-is-wire-contract-to-arch.md`.

**The in-process dispatch path is authorized on resources for the first time (2026-08-18).**
§5.2 makes the dispatch-level resource check primary and the handler's own check secondary;
`handle_execute` ran it and `_dispatch_local_execute` never did, so on a sub-dispatch the
primary check was absent and the secondary one exists in **8 of the 70** non-`__init__`
modules in `entity-handlers`. §6.2 assigns `system/handler:register`'s install-path
authorization to exactly the missing check. **`entity-core-go` has the same gap**
(`makeLocalExecute`, `core/protocol/local.go` — `Resource` nil in the `CheckPermission`
literal); rust unverified. Fixed at `00b2c05`; the candidate rule *"a second dispatch path is
a second boundary"* is **ratified**. Running the check then exposed a §5.5a granter-frame
question on continuation `dispatch_capability`s that no peer had an opinion on because no
peer was checking — filed as **SA-PY-10** and deliberately not tuned away, at the cost of one
WARN against core-go's join fixture. Against core-go's `validate-complete.sh python`
**@ core-go `41ecf0b`**: pass 1 `1594 · 1579 P · 15 W · 0 F · 0 S`, pass 1b (`--profile core`)
`745 · 631 P · 11 W · 0 F · 103 S`, pass 2 `55/55`, pass 3 `27/27`, substitute `8/8` — every
pass PASS, and core-go's new `subscriptions.events_vocabulary_filter` passes on its first run
against this peer. Also corrected: the cohort record's **CAP-6a ingest ✅ for py at
`70493c9`** was earned by the narrower probe, not by the peer — py was fail-open there and the
refusal lands at `55016d9`; core-go's "~20s stall" was that fail-open's shadow, not a separate
availability surface. See
`HANDOFF-2026-08-18-the-in-process-dispatch-path-was-never-authorized.md`.

**Both core-tier fail-opens closed; the full surface is green again (2026-08-17 h).**
CAP-6a **ingest** (a received capability whose `expires_at` / `not_before` / `created_at`
does not fit `uint64` was honored — under Python a bignum compares cleanly instead of
failing to decode) and the V7 §5.2 **`peers` dimension** (parsed since V6.0, read by
nothing, so every grant we issued authorized dispatch into any peer's namespace). Against
core-go's `validate-complete.sh python`, live at this tree from a clean environment:
**pass 1 `1594 · 1581 P · 13 W · 0 F · 0 S`, pass 1b (`--profile core`)
`745 · 631 P · 11 W · 0 F · 103 S`, pass 2 `55/55`, pass 3 `27/27`, substitute `8/8` — every
pass PASS.** The peers fix took two
attempts; the first read the target peer after the dispatcher had stripped the peer segment
and passed our tests while changing nothing, which is recorded in `AGENTS.md`. See
`HANDOFF-2026-08-17-h-the-two-core-tier-fail-opens-are-closed.md`. Its §4.1 is worth
reading before trusting any intermittent validator failure on this machine: four of them
this session turned out to be a peer from an aborted run still holding the suite's **fixed**
HTTP-poll port, which presents as a refused dial, a peer that never binds, or a content
fetch 404 that looks exactly like a serving gap.

**The L3 revision surface, and a validator run that corrected the conformance number
(2026-08-17 g).** `entity_sdk.revision` covers all nineteen `EXTENSION-REVISION` §4
operations; building it against `SDK-EXTENSION-OPERATIONS` §4 produced four new
`SPEC-AMBIGUITIES` entries (SA-PY-5 … SA-PY-8) and surfaced a `checkout-result` shape
defect we shared with core-go, now fixed here. **Against core-go's
`validate-complete.sh python`, run live at this tree: pass 1
`1594 · 1577 P · 13 W · 4 F · 0 S`, pass 1b (`--profile core`) `745 · 630 P · 10 W · 2 F ·
103 S`, pass 2 `55/55`, pass 3 `27/27`.** The four are a CAP-6a **ingest** fail-open (a
received token with a negative `not_before` is honoured), a V7 §5.2 peers-dimension
escalation, and two published-root vectors; the first two also fail the core profile.
Not bisected, so not labelled pre-existing — the 08-10 line below (`1566 · 0F · 0S`) is
28 checks and several sessions older. See
`HANDOFF-2026-08-17-g-revision-is-l3s-largest-surface-and-the-validator-found-four.md`.

**Cohort catch-up round (2026-08-10).** The inbox type cut, `EXTENSION-REGISTRY`
§6a.9.2, and the DISCOVERY §3.3 erratum are landed, and `tree:put` no longer re-derives
a received entity's authored `content_hash` (a V7 §1.8 break invisible while author and
receiver share a hash format). Against core-go's `validate-complete.sh`:
**pass 1 `1566 (1537 peer-attributable) · 0 F · 0 S`**, pass 2 `55/55`, pass 3 `14/16`.
The two remaining are core-go's — its validator sends `revoke-request` / `renew-request`
unsigned and asserts success, which §6a.9 forbids. See
`HANDOFF-2026-08-10-catchup-inbox-cut-6a92-and-the-unsigned-revoke-python.md`; §"Open
questions routed upstream" carries three items for arch. *(The 2026-08-07 and 2026-08-08
handoffs are the record for the cycles between this and the 08-05 entry below.)*

**Symmetric origination authority + the namespace flag day (2026-08-05).** The
`EXTENSION-SIGNALING` §6.5 (b) reciprocal grant is built **both-sided and assembled** —
the S5 packet's gate #3 assignment for this repo. The dialer mints the acceptor's mirror
of the §6.6 cap on a rendezvous establishment (the grant an inbound dialer would actually
receive, advertisement-filtered — Q2/Q2a, not the flat §4.4 floor), and — the half that
fails silently — the **dialer now serves the reach-back**: an inbound EXECUTE on a
connection we dialed was previously dropped as an orphan response, so the acceptor's
authority was real and reached no handler. Both halves are pinned live, and the
reach-back vector was verified to fail (by timeout) when the serving branch is disabled.

The same pass ran the re-diff the signaling handoff promised for "the day the corpus
lands", and found this client was on the **pre-flag-day side of the `system/nat/*` →
`system/signaling/*` rename**: the derivation hashes the literal type string, so every
rendezvous key differed from go's and rust's and **the peers could not have met at any
key** since 2026-08-02. The stage-bisect payload, the 18 live node tests, and the pinned
go-agreement witness all passed throughout — the node is mode-blind and the witness
predated the rename. Fixed; both cross-impl witnesses re-derived live from
`entity-core-go` @ `94b6583`.
See `HANDOFF-2026-08-05-reciprocal-grant-and-namespace-flag-day-python.md` — §4 carries
two carriage findings routed to arch.

**Signaling client (2026-07-30).** The `signaling` **client** landed on `dev` —
§2.2 key derivation, §3.1.1 pool selection, the §3 coordination messages with §3.1 blob
framing and the §3.2 read rules, and the three wrapped-surface operations, in
`entity_handlers/signaling/`. Built against Rust's go/py build brief; the server role is
deliberately out of scope (§1.2 makes it optional). **86 same-impl tests plus 24 live**
against real Rust nodes. See `HANDOFF-2026-07-30-signaling-client-stage1-python.md`.

The admission blocker that handoff filed against Rust — the shipped
`entity-signaling-node` seeded no capability policy, so a foreign peer got `403` on every
signaling op — is **closed** (Rust `9714f13`: `--open` / `--grant`, closed by default).
The owner-keypair workaround is deleted and the live suite now runs **as an ordinary
stranger**, which puts the admission model itself under test. Also landed since: go's
byte-identical §2.2 keys and §3.1.1 selections pinned here as assertions, and
`tests/interop/signaling_meet.py` — Python's driveable half of the cross-process go↔py
meet, green with Python on both sides. *(Those pinned key/selection values were
pre-flag-day on both sides and were superseded on 2026-08-05 — see above.)*

Earlier on the `v0.8.0` "Genesis" research-preview line: NETWORK Amendment 12 rungs 1–2
(the reactive liveness floor: `system/peer/status` writes + §5 keepalive) landed on
`dev` — see `HANDOFF-2026-07-15-network-rungs-1-2-python.md` for the cohort convergence
input. Next substantive work is the cross-impl convergence pass once a second impl
completes the floor, plus running the conformance + interop suites live against a current
reference peer (below). *(This section predates the 2026-07-2x continuation
STANDING-MODEL work now on `dev`; those handoffs are the current record for it.)*

</details>

## Next

1. ⛔ **The two SHA-384 `peer_issued` failures are the only reds we own.** `HASH_TYPE=sha384
   validate-complete.sh python` → `1754 · 1734 P · 17 W · 2 F · 1 S`, and both are
   `peer_issued` registry-resolve rows (`v1_resolve_happy_path`,
   `v5_precede_offline_identical_verify`), bisected pre-existing. Arch declined to rule on
   them — *"py bisected them; they are py's and predate revision 9"* — so nobody else is going
   to close them.
2. ⛔ **S-5's record store**, which unblocks four things at once: the `(author, request_id)`
   replay records, rev 6 #9's recommended bounds, every `stale_request` emission (the
   `now`/`bound` fields are already published and nothing writes them), and **K-21's discard,
   restart and crash-loop arms** — the clock seam is built and `discard` honestly answers
   `(0, R)` because there is nothing to give up.
3. ⛔ **`SA-PY-92`'s ruling — the one red on SHA-256.** The entity-native proposal §7.1 (an
   absent handler grant is fatal) and B-2/F107 + §6.8 (an absent grant is an empty authority)
   describe the **same observable**, and only one can be built. We are on B-2's reading with
   `missing_grant_fail_closed` red by decision, filed rather than patched. The reconciling
   reading needs a discriminator — *who installed this handler* — that nothing in the state
   records.
4. **Ruling 8: carried admission and the relay terminal hop** (go's `-10-13-a` §4). Unbuilt
   here and now unblocked: it *"sits on top of"* the core session and the session is in. Under
   §4.2a our relay is refused `401 not_session_author` the moment the session is on, so this is
   the next protocol-facing item. go has not built it either.
5. **rust's `CH-R4`** — after sending our own `CLOSE` a peer must keep delivering
   **EXECUTE_RESPONSEs** for its own outstanding requests and discard only EXECUTEs. §9 has no
   row for it; we will build it either way. ⚠ *"Discard everything after I closed"* is the
   natural implementation and it loses a response a caller is still waiting on.
6. **SHA-384, re-measured.** Skipped this round rather than reported stale; the two
   long-standing `peer_issued` rows are untouched.
7. **§7.8's floor mechanism** (rev 6 #11). Neither seat has it.
8. **Hold for the three filings** — `SA-PY-86` (rule the seam reading; go has the same ask
   open as A-R10-1), `SA-PY-87` (the advertisement-filter divergence, which decides whether
   one operator act reaches the seams at both seats), `SA-PY-88` (informational).
9. ⛔ **This file publishes and is written in internal SHAs — 118 of them a public reader
   cannot resolve.** `python3 ../entity-system-arch-tools/spec-tool/cli.py pins --root .` says
   `299 unreachable` across 26 declared docs, 118 of them here; it was 291 before this round
   and **we added 8 without fixing the idiom.** [ADR-0012] Am. 1 is explicit: published commits
   are authored fresh at the release boundary, so an internal SHA in a published document
   resolves to nothing. The tool runs in reader mode and exits 0, which is why this has grown
   quietly for months. Two ways out, and the choice is not obvious: cite by **content digest**
   in this file and keep the SHAs in `docs/status/` (where nothing publishes), or stop
   declaring `docs/STATUS.md` and publish a written-for-a-stranger summary instead. **Decide
   before the next release cut**, because `--gate` would block it today.
10. **Watch for arch deleting S-9's cache note.** go removes its own key cache next build
   unless arch objects; we hold ours until the text lands, then follow — and the row to watch
   is `peer_revocation_carried_by_another_refuses_authenticate`.

## Backlog

- Track the upstream spec as it lands and fold changes in. Per the **no-legacy policy**,
  delete legacy / deprecated / dual-format paths (and the tests that only assert them)
  once a path is confirmed not current-spec — verify against the spec before cutting,
  don't keep confirmed-legacy "just in case."
- Surface and route any spec gaps or ambiguities **upstream** rather than papering over
  them locally.
- The cross-impl peer validator's `local_files` profile is Go-scoped; Python not passing
  that profile is an **expected scope gap**, not a defect — keep it understood as such
  rather than chasing parity there.
- **The live go↔py meet** is the one open piece of the signaling gate: Python's side is
  built (`tests/interop/signaling_meet.py`, driveable by any language), Go's validator
  currently spawns both of its peers in-process.
  `HANDOFF-2026-07-30-signaling-client-stage1-python.md` §6. It is newly *meaningful*:
  before the 2026-08-05 rename it could not have succeeded.
- **Re-run the signaling interop suite against a live Rust node** post-rename, before any
  three-way-green claim — the keys moved.
- **The §7 punch is unbuilt here** (S5 packet gate #5), and there is no WebRTC substrate.
  §6.5 (b) is wired to `Peer.establish_via_rendezvous`, so the punch calls one existing
  site when it lands.
- ~~**Waiting on arch:** the signaling corpus is still uncommitted upstream~~ — **closed
  2026-08-05.** The corpus is committed (`EXTENSION-SIGNALING.md`,
  `PROPOSAL-CONNECTION-NODE.md`); the promised re-diff ran and found the namespace flag
  day (above). Two carriage findings routed back in the 2026-08-05 handoff §4.
- Open spec gaps / TODOs beyond the above: unknown / to confirm.

## Waiting on

- **The spec is upstream** (`entity-core-architecture`); this repo implements the landed
  spec and does not define it, so feature scope tracks what upstream lands.
- **Interop and cross-impl validation need a live reference peer.** `tests/interop/`
  requires a Rust peer started alongside, and the spec-conformance peer validator (see
  `docs/VALIDATING.md`) is an external, Go-hosted black-box harness that talks to a
  running peer over the wire — it is not runnable standalone from this repo. The
  authoritative cross-impl run is owned by the harness side at the release commit.

## Done recently

- **NETWORK Amendment 12 rungs 1–2 (the liveness floor)** — `system/peer/status` writes
  (`connected` both ends on establish; `suspect`/`transport-error` at the direct-dispatch
  seam with the behavioral no-clobber guard; `disconnected`/`keepalive-miss` from the new
  §5 keepalive loop), `system/connection` dialer-side transitions, the §5.1 ping op, and
  the six §3.13/NETWORK type registrations. Anchor vector reproduced (11 new integration
  tests). Surfaced + fixed two latent defects: dead-connection dispatch waiting out the
  full 60 s request timeout, and `Peer.stop()` deadlocking on Python 3.12+ while a remote
  held an open connection.
- **`v0.8.0` "Genesis" release** cut on `master`; the three published packages aligned to
  `0.8.0`; clone-fresh build verified (`make build` / `make test` green from a fresh
  clone with no sibling repos and no host toolchain beyond `make` + `podman`).
- **Build unified onto `make` + `podman` as the sole build door** — removed `mise` and
  the `docker-compose` alternate entrypoints; the `Makefile` drives raw `podman` over a
  pinned multistage `Dockerfile`, with podman resource caps added.
- **Conformance vectors moved out of `docs/`** into `tests/conformance/` so they survive
  the publish scrub (the content and type vector sets).
- **Multisig attenuation-across-depth vectors fixed** to spec-valid delegation chains —
  per-granter resource canonicalization correctly exposed that the stale tests granted a
  multi-sig root to a non-signer grantee; the implementation was right, the tests were
  wrong. Suite back to zero failures.
- **Encryption extension landed** — crypto substrate, three modes, a passphrase-wrapped
  (Argon2id) key-backup tier, and the associated entity type definitions. (The self-mode
  KATs run a memory-hard derivation and are marked `slow`.)
- **Registry extension** — a petname backend plus a peer-issued registry backend with
  live registration (register-request + issuer-policy) and a curated operator CLI.
- **Relay extension** — source-routing, raw-frame terminal-hop, and inbox-relay paths,
  exercised Python↔Go over a live wire.
- **Discovery extension** — substrate plus an mDNS backend and announce support.
- **Format agility / peer-id hardening** — Ed448 + SHA-384 support, content-hash-format
  negotiation, format-relative deletion markers and content paths, and identity loading
  that always re-derives the canonical peer id rather than trusting the file.

## Standing, not next

These two have been true since Genesis and stay true; they are not a plan.

- Run the conformance + interop suites live against a current reference peer to confirm
  green at HEAD — cross-impl reports lag, so trust a live run, not a dated report.
- Continue tracking upstream spec changes; fold landings in and prune confirmed-legacy
  paths as the spec settles.

⚠ **There were two `## Next` sections**, the one above the backlog and this one, and the
lower one was the older. A second section under the same heading is a second plan nobody is
reading — the actionable list is the single `## Next` above.
