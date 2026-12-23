# Changelog

All notable changes to this project are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project aims to follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## What the version numbers here mean

**The number below is this package set's own release version. It is NOT the protocol
version.** Each entry names the protocol level it targets on its own `Protocol:` line —
out-of-band, per [ADR-0002], which chose 3-field SemVer per implementation precisely
because a single string cannot carry both *which spec level an implementation targets*
and *the implementation's own release* without conflating two different things.

So: `entity-core` **0.12.0** implements Entity Core Protocol **0.8.5**, 0.11.0 implemented **0.8.4**,
and 0.10.0 implemented **0.8.2**. Those are two
numbers about two subjects, and they are expected to disagree. They will drift further —
a Python-side refactor bumps the left number and not the right one; a spec revision we
already satisfy bumps the right and not the left.

At the `v0.8.0` Genesis release the two numbers coincided, because the package version
was simply set to the protocol version of the day. That was a starting condition, not a
scheme, and reading it as one is what this section exists to prevent.

All four workspace packages — `entity-core`, `entity-handlers`, `entity-sdk`,
`entity-cli` — carry **one shared version** and release together. They are one tier-ordered
tree developed and tested as a unit; a mixed installation is not a configuration we test,
so the inter-package dependency floors move with each release.

**The version number is not the contract.** Conformance is ([ADR-0012]) — what this
implementation actually agrees with the Rust and Go peers about, measured, at a named
commit. A conformance emission pins `impl_version` to the git sha for exactly this reason.
Treat a number below as a label for a release, not as a promise about behaviour.

**This is a 0.x line and not a 1.0 API commitment.** Under SemVer 0.x we bump the minor
for added surface or a breaking change, and the patch for fixes.

## [Unreleased]

## [0.12.0] — 2026-12-23

_Protocol: Entity Core Protocol **0.8.5** (conformance suite **1.4**; 0.8.5 is the 0.8.4.20 text released under its own
number, with nothing normative moved, so the 0.8.4.x folds named below are all in it), `EXTENSION-NETWORK` **1.25**,
`EXTENSION-COMPUTE` **3.42**, `EXTENSION-QUERY` **1.13**, `EXTENSION-SUBSTITUTE` **1.6**, `EXTENSION-REVISION` **4.2**
and `EXTENSION-HOST-FILESYSTEM` **0.5**. REVISION 4.0 is the per-file merge, *each file is decided by its own writes*,
built here ahead of its fold behind a switch and now the only merge (3.20 and 0.5 each folding the amendment this peer built ahead of it: *two
heads with one root go in by one cross-link*, and HOST-FILESYSTEM's Amendment 10; 3.21, FOLLOWING Amendments 11 to 15,
built here after its fold; 3.22, FOLLOWING Amendment 16, *`since` names what the caller holds, and a version asked for
in `frontier` is served*, built here ahead of its fold), `EXTENSION-ROLE` **2.11** (which folded the proposal *a
role mints only under a caller's capability* with its Amendments 1 to 3, built here ahead of the fold). Built ahead of
their fold: the `EXTENSION-TREE`
draft *a tracked root leaves out one set, on both roads*, and `APP-CONVENTION-FILES` Amendment 14 (*a file is a
file-bundle entry*, links and empty directories with it). 0.8.4.10 folded the post-0.8.4 core proposals **`-F`** (Amendments 1 to 6), **`-G`** (1 to
3) and **`-H`** (1 and 2) and the `EXTENSION-COMPUTE` correction *a reactive re-evaluation verifies the authority it
runs under*; 0.8.4.11 folded **`-E`** E2 to E8, **`-A`** R1 to R4, R6, R8 and R9, and **`POST-0.8.3.38-D`** D1 to D4;
0.8.4.12 folded **post-0.8.4 `-I`** with `EXTENSION-NETWORK`'s *a dispatch marked `open_connection_only` takes rung
one and never dials*; 0.8.4.13 folded **`-J`** (*an entity-native handler runs the expression `register` recorded*),
**`-K`** (*a caveat binds delegation from its carrier, the chain step runs its passes in one order*), `-C` Amendment 4
and `-38-B` Amendment 1, with `EXTENSION-COMPUTE` 3.41 (*code that arrives as data runs with no authority*, *the
content-store allowance is `true`*); 0.8.4.14 folded **`-L`** (*the code names what the peer cannot do*); 0.8.4.15 removed `-I` from the core (*when a
host dials is the host's*), and this peer keeps that mode as its own (below); 0.8.4.17 is wording only; 0.8.4.18
folded **`-N`** with its Amendment 5 (*a mint at a caller's request passes on no more than the capability could*); 0.8.4.19
folded **`-M`** with its Amendments 1 to 5 (*what a reader verifies with travels to it, and two results are named*); 0.8.4.20
folded **`-C`** rows 57 to 70 (*where a copy disagrees with its home, the home governs*). This peer built each before its fold. Also built, ahead of their fold: the `EXTENSION-COMPUTE` draft *a closure's
authority follows its road, never its bytes, and a memo never crosses an authority* with its Amendment 1, the `EXTENSION-CONTINUATION` draft
*a resume is judged before it consumes, keeps its chain and mints its delivery token* with its Amendment 1, **`EXTENSION-CONTENT` v3.9** (the
drafts *the blob carries its chunk sizes* DRAFT 2, *one chunker for all content* DRAFT 1 with Amendment 1, and *a chunk
size is the sender's claim*), the `EXTENSION-TREE` draft *a trie key is routed by its own bytes*, `local/files:get-request`
from the `DOMAIN-LOCAL-FILES` v1.6 draft with its §11c (*a root never reaches the peer's own state*), and the `EXTENSION-QUERY` ruling that a query's per-result read is a tree
read, the binding-admission draft's Amendments 11 to 13 (*a proof ends with its record, whoever ends it*), and core
**`-P`** DRAFT 4 with Amendment 1 (*a grant grants what each of its entries grants*) with its companion DRAFT 3 with
Amendment 1 (`EXTENSION-QUERY` 1.13, `EXTENSION-COMPUTE` 3.42, `EXTENSION-SUBSTITUTE` 1.6). **`EXTENSION-REVISION` 3.18,
`EXTENSION-TREE` 4.20 and `EXTENSION-CONTENT` 3.10** as folded. Wire identifier `entity-core/1.0`._

### Changed in ways that can break an existing caller

- **Every peer runs `EXTENSION-REVISION` 4.0's merge, and the 3.21 merge is gone.** A path's state is decided by its
  own writes; going in is a sync merge that decides nothing and is named `{root, parents: sorted(cover), derived:
  true}`, so peers holding the same writes hold one version; an open conflict is a record at `{prefix}.conflicts/{p}`
  inside the version, and a person closes it by writing. What a caller sees move: `merge` no longer reads a merge base
  or this peer's own merge configuration (that decides only in the peer's own resolution, as a write on top of the
  derived version); two heads over one root answer `merged`, never `converged_identical`; a per-call `strategy`
  decides only what the sync merge left open; `cherry-pick` and `revert` take `strategy` and answer `undecided`
  where they need a decision, and a pick that writes nothing mints no version; the peer-local conflict store under
  `system/revision/{H}/conflicts/` and its `caller_side` are gone. Read conflicts from `.conflicts/` instead.
- **`merge_order` is removed** (REVISION 4.0, V4 retired). A config carrying it is no longer refused and is not read;
  it answered `400 config/invalid-merge-order` for an unknown value. `RevisionClient.set_config(merge_order=…)` is
  removed, and `converged_identical` is gone from the SDK's merge statuses.
- **The `entity-core start --revision-perfile` flag and `ENTITY_REVISION_PERFILE` are removed**: what they switched
  on is now the only merge. The build has one image again.
- **Five published `system/revision/*` types move, and their hashes with them.** `conflict` is 4.0's record, `{path,
  frontier, shown?}`, which is what the merge already wrote (the published type was the retired peer-local shape);
  `entry` gains the optional `derived` the merge already wrote; `config` loses `merge_order`; `cherry-pick-params`
  and `revert-params` gain `strategy`.
- **`system/role:define` judges a proposed grant readable before it measures the caller's authority** (the `EXTENSION-
  ROLE` proposal's Amendment 3): an unreadable grant, a `peers` template among them (`peers` takes no template), is
  `400 invalid_request`, or `400 unsupported_key_type` where a `peers` value in a key form the core does not admit is
  the only defect. It was `403 scope_exceeds_authority`, which told a definer holding `*` that it lacked authority.
- **A mint a denying chain does not refuse passes on nothing further** (core 0.8.4.18 §5.7). Under `no_delegation`,
  an exhausted depth or an unreadable caveat, a `request` whose `grants` is empty is still admitted, and the token it
  mints now carries `max_delegation_depth: 0` and lives within the chain's least `max_delegation_ttl`. It carried no
  delegation caveat, so its holder could delegate it.
- **Revoking a capability ends every grant built under it, however many own-behalf hops down** (core §6.2 rule 3).
  A handler registered at a caller's request may register another on its own behalf, and that grant names the
  first handler's grant as its `minted_under`. The liveness read followed one such link and stopped at the chain's
  root, so with the caller's token revoked or expired, handlers two or more hops below it kept dispatching. It now
  follows `minted_under` at every hop, and refuses a hop it cannot resolve, a cycle, or a walk past 64 links. The
  same read decides a policy entry's liveness and IDENTITY's configured grants.
- **The published `system/revision/fetch-params`, `pull-params` and `merge-params` types are REVISION 3.21's**,
  so their hashes change. `since` is declared a list of hashes and `fetch-params` gains `frontier`; `pull-params`
  declares `remote` required, as `pull` already treated it; `merge-params` and `pull-params` gain
  `keep_both_order_beside`. The operations already read every one of these fields this way.
- **`since` on `fetch` and `pull` is a list of version hashes** (REVISION 3.21 §4.4.6), on the wire and in the SDK:
  `RevisionClient.fetch(since=…)` and `.pull(since=…)` take a sequence. A single hash is answered `400
  invalid_params`. A version is left out when it is a member or an ancestor of one, and a member this peer cannot
  place is dropped alone. With no `since`, `pull` passes the content versions under its pointer for that remote, not
  the pointer itself, so a follower whose pointer is a cross-link the remote has since replaced no longer gets the
  whole history again.
- **On a criss-cross, `find-ancestor` answers the virtual base's name** (§3.3), `{root, parents: sorted(M)}`, which
  is no version this peer holds. It answered the member with the smallest hash. No merge reads a merge base.
- **A version is placed by the content versions under it** (§3.4): a peer at a cross-link over more content versions
  is `ahead` of one over fewer, and a follower at the smaller fast-forwards. They read as `diverged`.
- **`checkout` leaves a live write alone** (§4.4.4 invariant (2)): a path whose live value is not what the committed
  head binds is neither set nor removed, and the next version records it. It overwrote uncommitted changes. The landed
  §4.4.12 still says it overwrites them; this peer follows invariant (2), as go does (SA-PY-185).

- **Host files are served at `host/filesystem`, and `local/files` is gone.** A root is a directory the peer's owner
  names, served at `host/filesystem/{root}/`; its name is one lowercase path segment, and its configuration is at
  `system/config/host/filesystem/root/{root}`. `HostFilesystemExtension.add_root(name, filesystem_root=…)` takes no
  prefix, and the CLI's `--files` is `name:/path`. A path under no configured root answers `404
  root_mapping_not_found`.
- **A file under a root is bound as a file-bundle entry**, `app/file-bundle/file` `{content, ? executable: true}`:
  its canonical blob and whether it runs, and nothing else. Size, times and media types are no longer in it, so the
  same bytes are one entity whoever wrote them and when. A write that replaces a file keeps its mode, and a file
  arriving from another peer gets the executable flag its entry carries.
- **A deletion arriving from another peer never unlinks a file.** It moves the file into the root's
  `.entity-trash/` (kept 30 days), and only when the disk still holds what was deleted; a file changed on this disk
  since, or one this peer cannot compare, stays where it is and is recorded as a conflict. A file whose bytes have
  not arrived yet is not written until they have, and then is written with no further change to the tree.
- **The host filesystem's request rules.** An absent, multiple or wildcard resource answers `400 path_required`,
  `ambiguous_resource` or `malformed_resource`; a path that is not NFC, or not valid UTF-8, is `400
  malformed_resource`; two names on the disk that are one name once normalized are `409 conflict` for a write or a
  delete. When the operating system refuses an access the answer is `403 filesystem_refused`, never `404`. `list`
  pages by `cursor` and `limit` (default 256, at most 1000) in the byte order of the names, and reports `total`.
  `--files-exclude` keeps a path or a name pattern (`.ssh`, `*.pem`) out of every root; the peer's own state is
  always kept out.
- **Oscillation detection is gone**: the `oscillation_detected` status, the `oscillation_depth` config member
  (accepted, not read) and `RevisionClient.set_config`'s `oscillation_depth` argument. Two peers holding the same
  writes hold one version, so following each other ends. `MERGE_STATUSES` now lists `stale_local_head_retry` and
  `remote_empty`.
- **A request's ask is read at most at the peer's default.** A query `limit` above the maximum, or an evaluation
  budget or depth above the default, no longer makes entry order decide which grant entry applies. **A query naming
  `scope: "content_store"` that a grant admits answers `501 unsupported_scope`**: this peer keeps no content-store
  index, and answered such a query with tree results only.
- **The published root, and every tracked root, leave out `system/history/`, `system/tree/root`, the published root
  and its signature**, on the incremental road and on a full rebuild alike, so a peer's published root hash changes
  and a history write no longer republishes it.
- **Client-mode `fetch` sends the caller's `frontier`** (it was dropped), and a `404` to it is `502 remote_refused`.
- **A grant grants what each of its entries grants.** Where several entries of one capability cover an access, the
  one that applies is the first whose terms admit what the request asks for, not the first that covers it. An entry
  that grants less no longer hides a later one that grants the access; an earlier entry meant to cap a later one no
  longer does — write the cap on the entry it caps. Applies to queries, evaluations and substitute consults.
- **A query names its scope.** `scope: "content_store"` on the query expression asks for content-store results;
  a query naming no scope is a tree query, whatever the grant carries. A content-store query is admitted only by an
  entry carrying `allowances.scope: "content_store"` **and** `allowances.content_store_types`; `type_scope` alone no
  longer admits it. The refusal is `403 content_store_requires_types` (it was `content_store_requires_type_scope`),
  `403 scope_not_authorized` without the scope allowance, and `400 invalid_scope` for any other value. A
  `max_results` above 10,000 answers 10,000, and a named glob `type_filter` that `type_scope` excludes in part is
  refused rather than filtered. `count` ignores `max_results`. The open-access grant's query entry carries
  `content_store_types: {include: ["*"]}`.
- **An evaluation names the content-store tier.** `eval` and `install` resolve a hash with no path hint from the
  content store only when the request names `content_store_access: true`, and are refused `403` when no grant entry
  carries that allowance; the entry's allowance alone no longer does it. An installation records the ask, and each
  re-evaluation follows it. An evaluation may name `max_depth`. A `system/compute` limit above this peer's default now
  reads as the default.
- **REVISION 3.18.** A `merge`, `cherry-pick` or `revert` whose head moved after it was read answers `200` with
  `status: "stale_local_head_retry"` and no `version`, and applies nothing. A transcription leaves alone a path whose
  live value is neither the target's nor the replaced head's, so an uncommitted edit is no longer overwritten.
  `fetch` pages by the frame when no `depth` is named, serves a prefix that
  has a history and no head, and omits `head` rather than sending `null`.
- **`Connection.connect` refuses a dial that names no peer** and makes no discovery decision: pass `expected_peer_id`,
  or `accept_identity` to decide on the identity that answered. It raises `ValueError` before dialing.
- **The host filesystem configures no root until the peer declares its exclusion list**
  (`HostFilesystemExtension.declare_own_state` and `set_exclusions`, an empty list included); the CLI declares
  `~/.entity`. No root then reaches the peer's own state, a link to it included: every operation refuses it as a path
  outside the root, and a listing omits it. **Security:** a root over a home directory served the peer's key.
- **A peer no longer publishes a `system/signaling` manifest unless it runs the signaling node**, and a stored
  handler that declares a grant scope and holds no grant is refused `403 permission_denied`, where it answered `501`.

- **A shallow history is never merged on a guess** (REVISION 4.2 §3.4, §3.5). Where a cut history could hide the
  answer, `merge` and `find-ancestor` answer `409 shallow_history` with `version`, a version whose parents are not
  held, instead of merging; `find-ancestor` answers one base, the same whichever head is local. `pull`
  then asks the remote for those parents once and merges again, and answers `502 incomplete_walk` if they are not
  served; a `404 version_not_found` to any frontier it sends is `incomplete_walk` too, never `remote_refused`.
  Independent histories are `diverged`, so `VersionRelationship.UNRELATED` is gone.
- **A `.merge-rule` in the history decides before peer-local configuration** (REVISION 4.0 §2.3a). The
  `system/revision/merge-rule` that is the merge's state at the prefix's top-level `.merge-rule` decides each path by
  its first matching entry; a path no entry matches takes the default three-way. An entry naming a handler is
  skipped. This peer's per-type and per-path configuration decides only in its own resolution, as a write on top.
- **A request whose `bounds.chain_depth` is past 64 is refused `429 bounds_exceeded` at the dispatch layer**, over the
  wire and in process (EXTENSION-CONTINUATION §3.9); it was served unless it reached a continuation's advance.
- **NETWORK `close` no longer sends a `connect` `close` EXECUTE** (EXTENSION-NETWORK revision 4). It ends the session by
  the core's two-phase `CLOSE`. A peer that wants the other end to drop its subscriptions cancels them first.
- **Security: IDENTITY never removes a quorum's `quorum-publish` or `quorum-update`.** An arriving one that does not
  verify still seeds nothing, but it stays bound: it may verify once the identity it names arrives. IDENTITY's own grant
  no longer covers any quorum path.
- **The tree root tracker writes under the tree handler's own grant**, which now covers `put` at `system/tree/root`
  and beneath, and nothing a caller names. An application that installs `RootTrackerExtension` over a store with no
  peer behind it must bind that grant first, as for the other extensions.
- **CONTINUATION's join sweep and chain-error marker collection write under CONTINUATION's own grant**, never on the
  authority of the request that paid for them. A sweep write the grant does not cover leaves that join as it was.

- **`keep-both` merges field by field first, and names the kept copy so it keeps its extension** (kept-version H-8).
  Both sides are kept only where a field `keep_both_fields` names conflicts (default: every field); a conflict only on
  other fields binds one entity. `merge` and `pull` accept `keep_both_fields` and `keep_both_order`, per call; with an
  order, the side whose `data` holds the greater unsigned value in that field keeps the path, otherwise the smaller
  content hash. The copy is `{stem}.keep-both-{hex8}{ext}` (`notes.keep-both-0a1b2c3d.txt`), and `hex8` is now the
  first four bytes of the digest, as other implementations compute it: it was taken with the format code, so every
  name began `00` and two implementations merging one pair of heads made two versions.
- **`system/revision:push` answers `501 unsupported_operation`.** It sent two operations no revision handler answers,
  counted none as sent, and answered `200` with `status: "pushed"`. A `push` that cannot send never says it pushed
  (FOLLOWING DRAFT 2 Amendment 2, R-8). To record what a remote holds, `fetch` from it.
- **A `three-way` merge resolves a path whose two sides changed different fields of one entity** (`EXTENSION-REVISION`
  §5.2); every path both sides changed was a conflict. A key one side removed and the other left unchanged is absent
  from the result, a key set to null is not a removed one, and a path whose entity changed type on either side, or
  whose `data` is not a map, stays a conflict (FOLLOWING DRAFT 2 Amendment 1, R-7). A dry run stores no merged entity.
- **`system/attestation:supersede` and `:revoke` answer their own result types.** `supersede` answers
  `system/attestation/supersede-result` `{attestation_hash}` and `revoke` answers `system/attestation/revoke-result`
  `{revocation_hash}` (`EXTENSION-ATTESTATION` §6.2, §6.3); both answered `create-result`. `create-result` loses the
  `stored_at` member §6.1 does not define, and the published definitions of all three types match.
- **Security: a handler's own code writes under that handler's grant, and nothing else.** A hook, sweep, timer or
  recovery used to write as the peer, with no authority checked. IDENTITY's arrival pass, revocation sweep and
  `peer_config` link cascade, ROLE's exclusion sweep, REVISION's auto-version, CLOCK's advancement, HISTORY's
  recorder, SUBSCRIPTION's `lost` markers and terminations, COMPUTE's freeze and DISCOVERY's candidates now write only
  what their handler's declared grant covers; anything else is refused and not written. An extension's own dispatch
  with nothing presented runs under the handler it names, never a full-access grant. Each built-in now declares the
  grant its own code needs, and REVISION's narrows from the whole store to `system/revision/*` and its tracking
  configuration. An application that installs an extension over a store with no peer behind it must bind that
  handler's grant first.
- **Security: a record a validating operation did not write runs nothing.** A continuation, a compute subgraph
  record, a REVISION `applying` record or an IDENTITY peer configuration bound by a plain `tree:put`, or arriving by
  sync, no longer advances, re-evaluates, completes an apply, mints or anchors recognition. Write them through
  `install`, the apply, `configure` (or NETWORK's `maintain-peer`); a record planted over one of them disarms it.
- **Security: a ROLE definition or assignment written by `tree:put` mints nothing.** Call `re-derive` (or `assign`)
  under a capability that covers it.
- **ROLE `define` under a presented chain whose caveats deny the mint is `403 capability_denied` before the definition
  is written**, with or without assignees; a chain whose `max_delegation_ttl` is zero is `403 capability_expired` at
  `define`, `re-derive` and IDENTITY `configure`. ROLE `delegate` refuses at issue a child the chain could never use.
- **An identity whose `key_type` is present but not a string is `401` as an author and `403 capability_denied` as a
  granter**, not `400 unsupported_key_type`. **`deliver_token` of the wrong type is `400 invalid_request`**, ahead of the
  signature.
- **REVISION `pull` (and client-mode `fetch`) answers which party failed**: `502 remote_refused` with `remote_status`
  and `remote_code`, the transport's own code, `503 service_unavailable` when no responder was reached, `502
  protocol_error`, or `502 incomplete_walk` with `missing_hash` and `declared_by`. `remote_fetch_failed` and
  `incomplete_fetch` are gone. A `pull` with no `since` starts from the head it last took from that remote.
- **An entity-native handler's `compute/apply` under a supplied capability is ceilinged by its `max_scope`** when one is
  declared, not by its own grant. Its `resource` scope name is `null` when the request carried none, and a
  `system/protocol/resource-target` entity otherwise (it was a list).
- **`validate` counts a member's `type_ref` as a level whatever it reaches**: a member 64 `extends` links above a
  primitive is invalid.
- **`install` of a continuation with a `deliver_to` under a chain that denies the result token is `403
  capability_denied`.**

- **Security: only the dispatch the peer itself makes is the peer's own act.** A handler the peer started (a timer, a
  hook, startup work) is checked on every sub-dispatch under the capability it supplies, else its own grant; it ran
  with no check. A handler whose grant does not cover what it touches now gets `403 capability_denied`: widen that
  handler's grant. A dispatch the peer makes as its own act, presenting no capability, is no longer refused `403`.
- **A handler registered under a capability that has since been revoked answers `403 permission_denied`.** The `*`
  storage handler served it instead and answered `501 unsupported_operation`, so the revocation was never read.
- **An entity-native handler whose recorded body is not an expression this peer evaluates, or names an entity it does
  not hold, answers `501 unsupported_operation`.** It answered `400 invalid_expression` and `404 not_found`. `eval`
  keeps `400`.
- **A dispatch to a path with no handler answers `404 handler_not_found` on every road**; under a deliverer's ceiling
  it answered `403 capability_denied`.
- **The host filesystem answers a path under no root `404 root_mapping_not_found`** at every operation, as its
  Appendix A spells it; it answered `no_root_mapping`.
- **The host filesystem's `write` answers `400 ambiguous_input` when both `bytes` and `content` are present and
  `400 missing_input` when neither is**; both were `400 invalid_params`. Presence means not null, so an empty `content`
  is present (`{bytes, content: b""}` wrote the file). A present member of the wrong type is `400 invalid_params`.
- **Security: `system/attestation:supersede` admits `previous_hash` only if the request carries it in `included`, or
  it is bound at the request's resource and the caller may `get` it there**; otherwise it answers exactly as for an
  attestation not held, so `supersede` no longer reveals which attestations this peer holds. Carry the attestation you
  supersede if you cannot read it at the resource.
- **`system/inbox:receive` answers an untyped map (`primitive/any`)** with the same members; it named
  `system/inbox/receive-result`, which no specification defines. The pre-v7.8 operation name `deliver` is no longer
  accepted (`501 unsupported_operation`): use `receive`.
- **`entity_sdk.connect` takes exactly one of `expected_peer_id` or `accept_identity`**, and raises `ValueError`
  before dialing when given neither or both. A dial by address alone is a discovery dial, and one is never made
  implicitly (core §4.7, `SDK-OPERATIONS` §7.1 step 3). Pass the peer you mean to reach, or a predicate that decides
  on the identity the address answered with. **The CLI takes `--peer-id`** on every command that dials; without it the
  dial is a discovery dial, accepted on first use, and the accepted `peer_id` is printed to stderr.
- **`system/continuation:install` and `resume` refuse a `deliver_to` naming another peer's inbox with
  `400 missing_deliver_token`**, judged before anything is read, stored or consumed, and before the caller's authority
  is checked. It was `403 scope_exceeds_authority`, and an install whose `deliver_to` sat in a foreign capability's own
  namespace was answered `200` and stored. To have a result reach another peer, deliver it to your own inbox on this
  peer and forward it from there.
- **`resume` refuses an entry that is not a valid `system/continuation/suspended`** (no `chain_id`,
  `original_author`, `suspended_at` or `reason`, or one of the wrong type) with `400 not_suspended`, and leaves it
  bound. `abandon` still removes such an entry. Whoever writes suspended entries directly must write every member.
- **A result `deliver_token` is bounded by the delegation caveats of the capability it is minted under**: the
  installer's or resumer's at `install` and `resume`, the continuation's `dispatch_capability` at an advance. A chain
  that forbids a child answers `403 capability_denied` at `install` and `resume` (before anything is consumed) and makes
  no delivery at an advance; otherwise the token carries the remaining `max_delegation_depth` and expires within the
  least `max_delegation_ttl`.
- **`system/role:assign` and `re-derive` are judged as a delegation from the caller's presented capability.** A chain
  that forbids delegation (`no_delegation`, an exhausted `max_delegation_depth`, a caveat not understood) is
  `403 capability_denied` before the scope check, and nothing is written. Role-derived tokens carry the
  `max_delegation_depth` that remains and expire within the chain's least `max_delegation_ttl`. `define` under such a
  chain writes the definition and re-issues no token: existing assignees keep theirs and are reported as skipped.
- **IDENTITY controller capabilities expire no later than `created_at` plus the least `max_delegation_ttl`** in the
  configuring capability's chain. A held cap is reused only while it is unmarked, unexpired, and its `expires_at` is
  exactly what that rule gives at its own `created_at`; otherwise a fresh one is minted. Controllers configured under a
  ttl-caveated capability should expect their caps to renew within that ttl.
- **`system/type:validate` descends exactly 64 levels**, a level being one `extends` link followed or one step into a
  nested record; array elements, map keys and values and union variants cost nothing. A value needing more is
  `valid: false`, `field` the top-level member (`""` for the entity's own type). Deep `array_of` values failed from about
  34 nested records, and a chain of exactly 64 `extends` links failed. **A `system/type` whose `extends` names a type
  not held, cycles, or runs past 64 links is `valid: false`, `field: "extends"`**; it was reported valid.

- **`system/tree:put` answers the hash now bound at the path**, as a `system/hash` entity whose `data` is the written
  entity's content hash, or `ZERO_HASH` after a removal. It answered a `system/tree/put-result` map (`path`, `hash`,
  `uri`, or `removed`). Pass the answer back as `expected_hash` for the next conditional write. Compute's `store` and
  the `*` storage handler's `write` answer the same shape, and the SDK's `put` still returns the hash.
- **`system/continuation:resume` answers with the resumed dispatch's own response**, and runs it on the suspended
  request's `resource`, under the `resume` request's `bounds` (absent members take the peer's defaults) with
  `chain_depth` rooted at 0. It answered a `system/continuation/resume-result` wrapper, a type no specification
  defines, and dropped both the resource and `bounds`.
- **`resume` judges its request before it reads or consumes the suspended entry.** A request that is not a
  `system/continuation/resume-request` (a non-map `bounds` or `resolution`, a mistyped bound) is `400 invalid_params`,
  also at a path holding nothing, where it answered `404`; a mistyped bound was dispatched. The resumed dispatch runs on
  the suspended entry's `chain_id`, with each absent `bounds` member taking this peer's default. The `deliver_to` token is
  minted from the resumer's capability **before** the entry is deleted: a window already closed is
  `403 capability_expired`, and an inbox on this peer the resumer cannot mint for is `403 scope_exceeds_authority`, with
  the entry still bound (another peer's inbox is `400 missing_deliver_token`, below). The entry was deleted and the resumer answered `202` for a delivery that could not be made.
- **`system/continuation:advance` answers its `{advanced, …}` map as `primitive/any`**, and the manifest declares no
  output type for it. It named `system/continuation/advance-result`, a type no specification defines.
- **CONTENT v3.9: a blob carries `sizes`, and every producer writes FastCDC at 1 MiB.** The `system/content/blob` type
  gains the required `sizes` member, so its definition hash changes, and **every blob hash changes once**. Content
  written by this peer is now the same blob whoever writes the same bytes. `build_blob(data)` takes no chunking
  parameters; `build_fixed_size`, `build_fastcdc`, `DEFAULT_CHUNK_SIZE`, `MIN_CHUNK_SIZE` and `MAX_CHUNK_SIZE` are
  removed, and `CHUNK_SIZE`, `INLINE_THRESHOLD`, `recompute_blob` (the reader's recompute at a blob's declared
  chunking), `blob_defect` and `chunks_covering` are added. Empty content is `chunks: []`, `sizes: []`.
- **`system/type:validate` names `field: ""` for a failure inside no member** (a type or an `extends` chain that does not
  resolve, `data` that is not a map), and `"fields"` for a narrowing violation; it named `type`, `extends`, `data` or the
  narrowed member. A type that is or extends a primitive validates `data` as that primitive. A value nested deeper than
  64, or an `extends` chain longer than 64, is `valid: false`: it was `valid: true` with the depth left unchecked.
- **`connect:renew` with nothing to grant answers `200`** with a grant whose token's `grants` is empty, signed and
  recorded, at either end. It answered `403`.
- **`resume` and `abandon` take the suspended path from the request's one effective resource target** and answer
  `400 path_required`, `ambiguous_resource` or `malformed_resource` when it is absent, several or a pattern, and
  `400 not_suspended` for an entity of another type. They read `params.suspended_path` or `params.suspension_id` when
  the resource named nothing, and answered `missing_path` and `invalid_type`. `resume` now merges `resolution` over the
  suspended request's parameters (top-level keys, the resolution's win) and honours `deliver_to`, bounded by the
  resumer's capability. `abandon` answers `{abandoned: true, path}` as `primitive/any`, not an undefined
  `system/continuation/abandon-result`, and the manifest declares the `*-request` input types.
- **`system/type:validate` checks members whose declared type is a record, a collection, a union, or a type that
  extends a primitive.** A member holding a string where a record type is declared was `valid: true`. A nested failure
  is reported once, with `field` naming the top-level member, never a dotted path. A member whose declared type does
  not resolve on this peer is `valid: false`.
- **A request whose `params` hash is under a content-hash format this peer does not run is refused
  `400 unsupported_content_hash_format`**, carrying `request`, at member types and at a connect request. It was
  `400 invalid_request`. A request with any mistyped member is still `400 invalid_request` first.
- **`EntityClient.remove` raises `NotFound` for a path with nothing bound**, as the peer answers `404 not_found`. It
  returned silently. `entity-core rm` reports it instead of printing *Deleted*.
- **A `peer_id` whose key type or hash type is a code above 255 decodes**, as any minimal varint of up to nine bytes
  does, and a code this peer does not run is `400 unsupported_key_type`. It was `400 invalid_request`. A
  non-minimal varint, or one longer than nine bytes, is still `400 invalid_request`.

- **`system/capability:revoke` judges its `token` as a hash in the operation's parameters.** A token that is absent,
  not a byte string, does not decode, or is the wrong length for its format is now `400 invalid_params`, and so is
  `ZERO_HASH`; one under a content-hash format this peer does not run is `400 unsupported_content_hash_format`. All of
  these answered `400 invalid_request`, and any run of zero bytes, of any length, was read as the zero hash. The token
  is still judged before the revocation marker's path is authorized.
- **Compute code that arrives as data runs with no authority.** Three things change for an expression:
  - **A compute installation runs the expression it audited.** A reactive re-evaluation, and the rebuild of the
    dependency index at start-up, run the root expression recorded at `install`, not whatever is bound at the root path
    now. Rebinding the root path writes `root_expression_changed` at the result path and freezes the installation; to
    change what runs, install again.
  - **An expression read through `compute/lookup/tree` runs with no authority, in an empty scope.** It can compute
    a value from what it is given, but every write, handler dispatch or further tree read in it is refused, and so is
    any closure it builds. Code read this way had run under the reader's capability and scope.
  - **A closure's body runs with authority only if this evaluation built it with authority, or reached it by its
    hash.** A recursive function that found itself through a tree path now fails (`not_found` or
    `permission_denied`); recurse by self-application instead, passing the function as its own first argument.
- **An entity-native handler runs only the expression `register` recorded.** `register` now stores, on the handler's
  `system/handler` entity, the hash of the expression bound at its `expression_path`. A dispatch finding another
  expression there is refused `403 permission_denied` and nothing runs; to change a handler's body, `register` it
  again. Nothing bound there is still `501 unsupported_operation`, and that answer now comes after the dispatch's
  permission and handler-grant checks: a handler whose grant fails is `403 permission_denied` even with no body.
- **A trie key is routed by its own bytes.** Keys were Unicode-normalized (NFC) before routing, so a key holding a
  decomposed character produced a different root from other implementations. A tree holding such a key has a new
  root; trees of NFC keys, which includes every ASCII key, are unchanged.
- **A send that fails under a request answers `503 connection_broken`**, or `503 recv_timeout` when the request's
  deadline passed, whether or not the dispatch was marked `open_connection_only`, and the request is not sent again.
  An unmarked send answered `502 bad_gateway`; a marked one answered `503 no_open_connection`, or was sent a second
  time over a session the target had opened, so a request the target may already have run could run twice. Resend
  only as a new request. A peer that cannot be reached at all is still `502 bad_gateway`.
- **A grant entry carrying a `constraints` key its handler does not declare authorizes nothing anywhere**, as the
  dispatcher already treated it. The checks a handler makes on its caller's behalf (`HandlerContext`'s tree reads
  and its serve-bound ceiling), `system/capability:revoke` and `:configure`, revision history reads, the registry's
  resolver configuration and decisions, subscription re-arming, local-files admission, content-store admission, the
  serving surface's scope check, and compute's tree reads and writes, `compute/apply` and `install` each read such an
  entry as unconstrained. A grant that relied on one must drop the key or use a handler that declares it.
- **An unknown, unreadable or mistyped key in a capability's `delegation_caveats` refuses only links delegated from
  it** (`403 capability_denied`), not the capability itself, which is now admitted for its own grants. A
  `DelegationCaveats` holding a value this implementation could not read refuses to re-encode (`to_dict` raises)
  rather than drop it.
- **A capability chain is judged in one order**: structure (type, multi-granter rules, unmatchable patterns) over
  every link, then the address formats of every link, then the root's trust, then each link from the leaf. A chain
  with faults in two of these now gets the earlier one's code: for example `403 capability_denied` for a structural
  fault where an unsupported address format answered `400`, and the root's `403` where an unresolvable grantee
  further down answered `401`.
- **A `peers` value in a grant that does not decode as a peer id is `400 invalid_request`** at `request` and
  `delegate`; `400 unsupported_key_type` is kept for one that decodes to a key type this implementation does not
  support.
- **A registry `revoke-request` or `renew-request`, and a `system/signature:keep`, are this peer's own act only when
  the dispatch says so**, not when the request's author is this peer's identity. An in-process sub-dispatch, or a
  request this peer's own key signed under a capability, now needs the registrant's proof, or takes the caller's road
  for `keep`.
- **Three published types match the protocol's definitions exactly.** `system/handler/manifest` has no `extends` and
  an optional `pattern`; `system/protocol/connect/session-proof` requires `channel` and `declarations`;
  `system/protocol/error` has only `code` and `message` (fields an extension adds to an error are still sent where
  that extension says). The core handlers' manifests no longer name an output type for tree `put`, handler
  `unregister`, or capability `revoke` and `configure`.

- **A newly minted handshake token no longer revokes the earlier one.** A token delivered at `authenticate`, at
  `system/protocol/connect:renew`, or with the grant this peer sends when it dials stays valid until it expires or is
  revoked, whatever is minted for the same identity afterwards. A second connection no longer ends the first, a
  `renew` on one connection reaches no other, and handlers and policy entries a peer registered or configured under
  an earlier token keep working. **To withdraw a peer completely, change its policy entry first, then revoke every
  token in `Peer.issued_roots_for(identity_hash).roots`**, and treat the withdrawal as complete only when the result's
  `complete` is true.
- **A handler registered under a token keeps working when that token's issuance record is dropped**; revoking the
  token still ends it. Policy entries already behaved this way.
- **`system/capability:request` and `:delegate` refuse a token that would be born expired** (`ttl_ms: 0`, a negative
  `ttl_ms`, or a ceiling already in the past): `403 capability_expired`, and nothing is minted or stored.
- **`system/type:validate` reads `type_name`**, not `type_path`. A request still sending `type_path` is validated
  against the entity's own `type`.
- **Tree listings show paths bound to a `system/deletion-marker`**, like any other binding. To delete a path, put
  `null` at it.
- **A write whose single resource target ends in `/` is refused `400 malformed_resource`** (`system/tree:put`,
  handler `register`/`unregister`, and every other operation that requires a resource). A `/` at the end names a
  listing; `system/tree:get` still lists there.
- **A signature under a key type this implementation does not verify is refused `400 unsupported_key_type`**, both
  for a request's author and for a delegation link's granter. It was `401` or `403`.
- **A grant whose `peers` scope does not include this peer authorizes none of this peer's paths.** The per-path check
  read a grant's `handlers`, `operations` and `resources` but not its `peers`, so a capability holding one grant valid
  here and another scoped to a different peer could reach, through the second, paths the first excludes: listed,
  read through `system/tree:extract` and written through `system/tree:merge`, each with `resource` omitted. Every
  listing, bulk read and extension that checks a path now matches `peers` against this peer.
- **The query handler applies only the `constraints` and `allowances` of a grant the request is authorized under.**
  It could pick a grant scoped to another peer, or one whose `constraints` carry a key the handler does not declare,
  and apply that grant's `allowances` (`scope: content_store` included).
- **The query handler applies the first grant, in the capability's order, that authorizes the whole request — its
  `resource` included.** With two grants for the same operation covering different paths, a request on a path only
  the second covers was given the first grant's `allowances`.
- **Every link of a capability chain must be a `system/capability/token`, or the chain is refused
  `403 capability_denied`** — the presented capability and every parent it names, before any signature is checked.
  The same holds for the chain a registered handler's grant or a policy entry rests on (the handler is refused
  `403 permission_denied`, the entry grants nothing) and for a handler grant itself. An entity of any other type that
  carried a token's fields and its granter's signature, a signed document for instance, was accepted as a
  delegation from that granter.
- **A policy entry that cannot be read grants nothing, and `default` no longer replaces it.** An entry whose
  `minted_under`, `expires_at` or `ttl_ms` is malformed, whose `data` is not a map, that is not a
  `system/capability/policy-entry`, whose `grants` is not an array, or whose bound content is not held, was either
  applied as if it were valid or skipped so that `default` applied instead. It now matches the identity and grants
  nothing beyond the floor. A `minted_under` of `null` is still read as absent. `capability:request` under such an
  entry now answers `403 scope_exceeds_authority` rather than `500 internal_error`.
- **The compute handler applies the `constraints` and `allowances` of the grant that authorizes the evaluation, not
  fields beside `grants`.** It read `allowances` and `constraints` from the top level of the capability, which a
  capability does not define, so a grant's `system/compute` operation and depth limits were never applied and
  `content_store_access` could be granted by a field a delegation never checks. An `eval` under a capability with no
  grant that authorizes it is refused `403 capability_denied`. Reactive re-evaluation applies the grant that
  authorized the installation; entity-native handler bodies apply the tightest limit any grant carries, and
  `content_store_access` only when every grant carries it.
- **A compute installation stops when its capability is revoked.** Reactive re-evaluation checked only that the
  installing capability had not expired, so an installation kept reading and writing after that capability, or any
  capability it was delegated from, was revoked, and after the record of the token it rests on was dropped. Before
  each re-evaluation the stored capability is now checked: still held, every link a capability token within its
  validity period, none revoked, and the record of its root still held. If any check fails, the result path gets
  `installation_grant_invalid` and the installation is frozen.
- **A compute installation stores the capability token the installer presented**, by its own hash, where it stored an
  unsigned copy of its fields under another type. **`install` with no capability is refused `403
  capability_denied`.**
- **A compute installation's re-evaluation budget is the `system/compute` limit of the grant that authorized the
  `install`**, not the tightest limit across every grant in the capability. `content_store_access` on the reactive road
  comes from that grant too. An installation whose capability no longer authorizes its `install` is frozen
  `installation_grant_invalid`.
- **A query reads each result as a `system/tree` read.** Each result was checked against the caller's grants for
  `system/query` itself, so a caller holding a query grant over a path, and no tree read there, was given the results
  (a disclosure), and a caller holding the tree read with a query grant naming other paths got none.
- **The creator-authority check refuses a capability chain with a link that is not a `system/capability/token`**,
  at continuation install, subscribe, and the check compute's `install` runs on embedded capabilities: `403`, and
  nothing is stored. Each accepted a writer found as the granter of an entity of another type, and stored a chain
  every verifier refuses. A subscription's stored capability is checked the same way before each delivery.
- **The substitute chain is consulted under the first grant that authorizes the consult, and only that grant's
  `source_peer_id` and `substitute_types` apply.** It combined every matching grant, so one grant's source and
  another's substitute types could together permit a consult neither allowed.

`system/protocol/connect:renew` is unchanged from 0.11.0: it takes empty params and needs no signature.

### Fixed

- **An entity-native handler registered over the wire is ceilinged by the `max_scope` it declared** (core §6.8 row
  1, as `-C` rows 65 and 70 amend it). An act its expression makes on its caller's behalf, a `compute/apply` under
  the caller's capability, was bounded by the handler's own grant whatever its manifest declared: the
  `max_scope` that `system/handler:register` stored was dropped when dispatch resolved the handler. So the
  handler was refused a path its `max_scope` covers and its grant does not, and allowed a path its grant
  covers and a narrower `max_scope` does not. **And what the handler reads on its own behalf is judged by its
  grant alone** (§6.8 row 2): a declared `max_scope` that did not cover the handler's own program refused it
  that program, on every registration road. A handler declaring no `max_scope` is unchanged.
- **A merge over a shallow history finds the state wherever REVISION 4.2 §3.5 says it can** (*At a shallow
  boundary*). A boundary is a version held without all its parents. The merge refused `409 shallow_history` the
  moment a walk met one. It now walks to the boundary and decides from what it knows there: a path whose writes
  all lie above the boundary takes them; a path no head wrote takes the heads' common binding; and where both heads
  changed a path over a boundary that wrote it, the boundary is the base, and a conflict that leaves open is the
  answer. Everywhere else, including wherever that base would resolve the path, the answer is still `409`, naming
  the boundary 4.2 names. So the answer is the one a peer holding the whole history gives, or `409`. A history with
  no boundary is merged exactly as before.
- **A `merge` from strictly behind answers `fast_forward` whatever per-call values it carries** (REVISION 4.2
  §4.4.4). Where the remote was itself a sync merge, a call carrying a `strategy` answered `merged`, naming the same
  version. **And a call whose per-call values decide nothing is never resolved by this peer's own merge
  configuration**: it answers the sync merge's version, the conflict left open. It was resolved by the peer's
  configuration whenever the call's values decided nothing.
- **A commit that finds the head already there keeps the live tree in step** (REVISION 4.0 §4.4.1): after an
  auto-versioned write, the commit that dedups now unbinds the closed conflict's live record, under the caller's
  capability and refused whole as any commit is. It left the record until the next merge or checkout.
- **An open `.merge-rule` is recorded, and no merge reads a rule from it** (REVISION 4.0 §3.6, 4.1 §2.3a): its state
  is its default-rule decision, displayed with a record at `.conflicts/.merge-rule` like any open path, and the sync
  merge, a merge a person asks for and the peer's own resolution each take the default rule while it is open.

- **A `merge` or `pull` answering `already_in_sync` or `already_ahead` names no `version`**, as `merge-result`
  declares. It named the local head, though nothing was made and the head did not move.
- **Under the per-file merge, `resolve`'s `remaining_conflicts` counts only the conflicts the caller may read**, as
  `status` already did.
- **A `pull` that deepens past a shallow history now fetches the trees of the versions the deepen brings.** It
  fetched their version entries only: the walk that decides which versions to fetch counted the missing parent the
  remote pointer names as already held, and stopped there. The remote pointer then reached versions whose files
  this peer did not have, so a later `checkout` or `diff` of one failed. A remote that sends whole small trees with
  its `fetch` page (as this peer does) hid it; one that sends version entries alone shows it.
- **A version asked for in `fetch`'s `frontier` is served even when it is behind `since`**, and the walk
  from it still stops at `since`. It was withheld and the page came back empty, so a caller that held a version
  without its history could get one missing ancestor only by fetching the whole history again.
- **A delete against an edit left open keeps the edit at the path** (REVISION 3.21 §2.3). Under
  `three-way-fallthrough` the path's strategy now decides it; left open, the edit is the one shown. About half the time the deletion marker was bound instead and the file vanished. Under
  `keep-both` the edit holds the path with no copy and no conflict.
- **A per-call `source-wins` or `target-wins` decides only paths both sides changed.** It overrode every path the two
  heads bound differently, so a file only this side had changed went back to the other side's older entity.
- **A merge's binding at a path is one step with its check** (§4.4.4 invariant (2)): a write that lands after the
  check is not overwritten.

- **`host/filesystem:delete` tells subscribers the file was deleted.** It removed the binding without an event, so a
  follower, a sync or a revision tracker never saw the deletion.
- **A root's record of its disk survives a restart over the same store**: the identity recorded when the root was
  configured (a directory put in its place while the peer was down is no longer taken for it), a reverse write still
  waiting, the last refusal, name collisions and conflicts. A file a deletion from elsewhere kept as a conflict is
  bound again.
- **A reverse write the filesystem refused is retried when the root's watcher starts**, and no longer each time any
  content arrives.
- **`pull` reaches its remote.** The revision handler's own grant declares its outbound `fetch` and `fetch-entities`
  at every peer (FOLLOWING §17.1). Without it, this peer refused every `pull` `403 capability_denied` before asking the
  remote anything.
- **Closing a session this peer dialed answers what it admitted before the close.** NETWORK `close` now drains it:
  a request the other end sends after the close began is refused `503 session_closing`, one already admitted is
  answered, and only then is `CLOSE` sent. It cut the admitted request off, which reached its caller as
  `connection_broken`. A dialed session the other end closes first is answered the same way, with this peer's own
  `CLOSE`; it was dropped without one, so the other end saw a truncation.
- **A peer-local merge config's `pattern` matches the path within the versioned prefix**, under any prefix
  (REVISION §5.1). It was matched against the prefix and the path together, so it fired under no real prefix.
- **Security: a stored record's authority ends as soon as anything rewrites it.** Every write that changes the
  binding at a path, or removes it, ends the proof that let the record there act: a continuation's own decrement, another
  writer's `put` or removal, a sweep. Binding an older copy back no longer restores it. Before, the bytes of a
  continuation that had since advanced, or that another writer had replaced, dispatched again once bound back, as did
  a computation's subgraph record.

- **A peer that is closing now tells its callers what it did not admit** (core §4.0 *Close*). A new EXECUTE on a
  session this peer is closing is refused `503 session_closing`, signed and naming its request, so its caller may
  send it again elsewhere. The peer still answers every request it admitted, sends `CLOSE` only once none is left,
  and discards any EXECUTE after that. `entity-core start` closes its sessions this way on SIGTERM, SIGINT or the end
  of `--max-lifetime`, for up to 30 s. A second signal stops at once. Before this, a request that arrived during
  shutdown was never read, and a caller over `plain` could not learn that it had not been admitted.
- **Security: on a connection this peer dialed over `plain`, a request from the other end with no `expires_at` was
  served.** It is refused `400 invalid_request`, as on connections this peer accepted (core §4.2a). And a request this
  peer sends back over a session the other peer opened now carries `expires_at` over `plain`; every conformant receiver
  refused it before.
- **`compare`, `compatible`, `converge` and `reconcile` on `system/type` no longer hang the peer** when stored type
  definitions without a text `name` extend each other in a cycle. The walk did not end, and it held the event loop.
- **A handshake under a capability chain whose `max_delegation_ttl` is too large to add to the current time** mints a
  token with no `expires_at`, and reuses it on reconnect. Each reconnect minted a new token and revoked the one in use,
  with every delegation rooted at it.
- **A role whose `metadata.ttl` overflows when added to the current time** no longer mints an `expires_at` other peers
  cannot decode; the term is ignored. A negative `metadata.ttl` is ignored rather than minting an expired token.
- **A closure stored in a record or an array that a closure's environment captured keeps its authority** when taken
  out and applied. It came back as a bare `system/hash`, and `compute/apply` answered `type_mismatch`. Stored
  `compute/scope` entities and their hashes are unchanged.
- **A depth-limit suspension records as `original_author` whoever began the chain.** From the second hop on it
  recorded this peer.
- **A caller accepts a `503 session_closing` signed by the session's peer** that names its request, also when the
  request was addressed to another peer through that session. It was discarded and the call waited out its deadline.
  Treat it as not admitted, and resend under a new `request_id`.

- **An in-process sub-dispatch is checked under its own authority, never the capability its caller presented.** The
  child's checks read the capability the dispatching handler supplied, else that handler's grant; the caller's
  capability travels down the chain for attribution only. A handler whose own grant did not cover an act, serving a
  caller whose capability did, could `revoke`, `configure`, `register`, write to the tree or read through every
  handler-side check with the caller's authority. A value recorded at a sub-dispatch (`minted_under`, a subscription's
  owner) now names that authority.
- **A mint at a caller's request is judged as a delegation from the capability presented.** `capability:request`,
  `configure`, `handlers:register` and IDENTITY `configure` refused nothing for `no_delegation` or an exhausted
  `max_delegation_depth`: a holder whose capability forbade delegation could mint itself a caveat-free one. Now
  `403 capability_denied`, before scope; the minted token carries the depth that remains and expires within the least
  `max_delegation_ttl`. A mint whose `grants` is empty is never refused. The handshake, `renew` and the dialer's grant
  carry what their policy entry's chain allows, and a held handshake token is reused only while its caveats match.
- **A handshake token renewed or granted at the dialing end could outlive its policy entry by milliseconds**: the
  entry's remaining lifetime was read before the mint's own clock. Both are now one reading.
- **A compute closure read from the tree no longer runs with authority because its bytes match one the evaluation
  built.** Authority was keyed by the closure's hash, and anything that reproduced the bytes received it. It now
  follows the road the closure came by, and a captured environment is restored as it was bound. An environment that is
  not held and one held but not admitted answer alike, `scope_unreachable`; the first answered `not_found`, which told
  a caller which it was.
- **A value a compute `store` wrote is recorded as created by the evaluation**, whichever write path ran.
- **At the dialing end, `renew` is rate-limited per session peer.** Every dialed session shared one bucket.
- **A content-mode `local/files` write of a malformed blob, or of a chunk whose length is not its `sizes` entry, is
  `400 invalid_params`, and nothing lands.** Reassembly and verification refuse both.
- **A zero-byte `local/files` write writes an empty file.** It was `400 missing_input`.
- **`system/inbox:receive` stores the message entity as it arrived.** A message that was not a
  `system/inbox/delivery` was re-wrapped as a new delivery holding it in `result`, so whoever read the inbox path found
  a delivery where the message should be; a delivery also lost any member beyond its three. Both are stored as sent.
- **The peer's own `system/capability:revoke` passes the path check**, as its own `configure` already did.
- **A suspension written by the depth brake carries its chain's `original_author`**, and omits an absent `resource`.
- **A response to a request authored by another identity than the session's peer carries this peer's
  `system/peer`**, so its author can verify it without having met this peer: the `202` and every refusal from member
  types on. Naming `deliver_to` alone no longer carries it; a delivery is an EXECUTE, judged as one. A response to a request sent
  to a peer other than the session's is verified under a carried `system/peer` whose derived `peer_id` is the request's
  `audience`; the session's key decides nothing about it.
- **A compute expression read through the tree can no longer resolve, by hash, a scope the evaluation captured with
  authority.** Its hash can be computed from a guess at its bindings, so code without authority could test a guess and
  return the answer as its value. A frame without authority now resolves by hash only what such a frame put.
- **A `resume` or `abandon` that presents no capability, on a dispatch that is not this peer's own act, is refused
  `403 capability_denied`** before the suspended request is read or consumed. Each ran under the continuation
  handler's own grant.
- **`system/handler`'s published type carries `expression`**, as core 0.8.4.13 writes it.

- **A response to a request this peer sends back over a session the other end opened is accepted only if it passes
  the caller's test**: signed over its root by the peer the request was sent to, and naming that request. Any frame
  carrying the request's `request_id` ended the wait, so a forged, unsigned response was accepted as the answer. A
  response that fails is now discarded and counted, and the request stays outstanding until its deadline, as on
  connections this peer opens.
- **An oversize frame no longer ends the session.** It is answered `413 payload_too_large` as soon as its length is
  read, its body is then read and discarded without being held, and the session continues, so requests already in
  flight on it are answered. Before the session is established nothing changes.
- **A compute installation's re-evaluations run under the grant entry `install` matched** when the stored
  `system/handler` for `system/compute` declares different constraint keys from the built-in manifest (after
  `system/handler:register` rewrote it, or on a peer built without type registration). They read the manifest's
  keys, so they could run under another entry's budget.
- **A `HandlerContext` with no constraint-key resolver reads no constraint key as declared** at the query and
  substitute grant readers, as everywhere else: an entry carrying a constraint authorizes nothing there. Such a
  context read every entry as declared. Contexts a peer builds always carry the resolver.
- **`compute/lookup/tree` checks the handler's serve bound** as well as the reader's capability, on every road an
  expression runs (explicit `eval`, entity-native dispatch, reactive re-evaluation).
- **`install` admits a hash lookup with no path hint when its authorizing grant entry carries
  `content_store_access: true`**, which every re-evaluation of it then reads. It was refused at `install`.
- **A frame cut off by the transport ending is answered `400 invalid_request`** before the session closes. It was
  closed with no answer, as a frame cut by a received `CLOSE` correctly still is.
- **A `system/network:maintain-peer` marked `open_connection_only` with no open session changes nothing**, including
  the transport address it names, which it wrote before refusing. With a session open it is the ordinary call.

- **`allowances.content_store_access` is carried only by the value `true`.** A grant entry whose value was merely
  truthy (`1`, `"yes"`, a non-empty list) let a compute evaluation resolve any hash in the content store. An allowance
  widens access, so anything other than `true` now carries nothing; a grant that relied on another value must say
  `true`.
- **A capability created in the future is now judged not-yet-valid before anything else** about its time bounds.
  When its interval was also empty or already over, it was answered `capability_expired`.
- **A policy entry checks every link of the capability it was configured under**, as a registered handler's grant
  already did. An entry configured under a delegated token whose parent had expired kept granting.

### Added

- **The per-file merge, behind a switch** (`entity-core start --revision-perfile`, or `ENTITY_REVISION_PERFILE=1`;
  `make build PERFILE=1` builds an image tagged `entity-core-py-perfile`). It is the `EXTENSION-REVISION` draft that
  will fold as 4.0, *each file is decided by its own writes, a sync merge decides nothing, and a conflict travels in
  the version*, built to its DRAFT 12. Off by default; with it off, nothing here changes. With it on:
  - a file's state is decided by the writes to it that no later write to it supersedes. Going in decides nothing,
    so peers that hold the same writes hold the same version, in any order of merging. Such a version is marked
    `derived: true` and its parents are the writing versions under it;
  - an open conflict is recorded **inside the version**, at `.conflicts/{path}` in the prefix, naming each
    concurrent write. Every peer that holds the version shows it, and a person closes it by writing: accepting
    what is shown, taking the other side, or editing. Removing the record and committing accepts what is shown;
  - a merge asked for with a per-call strategy is the sync merge plus that person's decisions, recorded as an
    ordinary write. This holds when the merge is a fast-forward too: a version that carries an open conflict,
    merged into a head behind it with `source-wins`, is decided in a write on top of it;
  - a receiver checks every derived version before it goes in, and refuses one that does not recompute with
    `409 derived_mismatch`, naming the version and the first path where it differs. A `pull` computes a derived
    version's tree from its parents and never fetches it;
  - `resolve` acts on the record in the prefix; the per-peer conflict store is not used. It removes a kept copy
    only while the copy still holds the entity it was named for: a copy someone edited is theirs, and stays;
  - `cherry-pick` and `revert` record no conflict anywhere. Where the head has changed a path the pick would change,
    or holds that path open, the call's `strategy` decides (`source-wins` takes the pick's side, `target-wins` keeps
    the head's); without one the pick changes nothing and answers `200` with `status: "undecided"` and, in
    `conflicts`, the paths the caller may read (none, and no `conflicts`, where it may read none). Any other
    `strategy` answers `400 invalid_strategy`. A pick judges a path by what the head holds there, not by its
    history: a head that changed a file and changed it back has lost nothing to the pick. A pick applies a change to
    any file, a kept copy someone edited included; it skips only the conflict record and a kept copy still holding
    the entity it was named for. With `source-wins` over an open conflict it ends the conflict's kept copies, as
    `resolve` does. A pick that would change nothing makes no version and leaves the head where it is, answering
    `cherry_picked` or `reverted` with no `version`.
  - a peer's own merge configuration resolves what going in leaves open, in a write on top of the derived version,
    only where no write in the conflict already resolved one. A configured built-in strategy decides as the
    version's rule would with it in; a conflict holding a delete goes to the configured `deletion_resolution`, never
    to a merge handler; a handler is asked only where the conflict holds exactly two different entities (two writes
    of one entity are one value). A conflict it closes leaves no kept copies behind;
  - `commit` keeps the live tree's conflict records in step with the new head, and a caller who may not `put` a
    record the commit would change is refused whole, `403 capability_denied`, with no version made and the head
    where it was. Auto-versioning leaves the live records alone; the next commit, merge or checkout brings them in
    step.
- **`host/filesystem:watch`: a root's file watcher** (HOST-FILESYSTEM §4.5, §6), on Linux. `{action: "start"}` on
  the resource `host/filesystem/{root}` binds what the root holds, then binds each change on disk within the debounce
  window (`debounce_ms`, default 2000). The watcher's state is at `system/config/host/filesystem/watch/{root}`. It
  reports `"active"` only after its first scan succeeded, and `"error"` with the reason otherwise. An absent or
  unreadable root unbinds nothing. A scan that would unbind every file of the root, or more than
  `max_unbind_fraction` of them, unbinds nothing: it reports `"held"` with `held_unbinds` and a `hold`, and the owner
  releases it by writing `confirm_hold` equal to `hold`. A directory at the root's path that is not the one configured
  stops the watcher (`"error"`, `root_identity_changed`), and `watch` answers `409 conflict` until the owner writes the
  root's configuration again. A watcher that was running resumes when the peer restarts. On a host without inotify the
  manifest omits `watch` and a caller gets `501 unsupported_operation`.
- **Links and empty directories under a root are files' peers**: the watcher binds a link as written,
  `app/file-bundle/link` `{target}`, never followed, and an empty directory as `app/file-bundle/directory` `{}`. One
  synced in from another peer is written as a link or made as a directory; a link whose target leaves the root is not
  written and is recorded. A deletion from elsewhere moves a link (never what it points at) to the trash when the disk
  holds that link, and removes a directory only while it is empty.
- `merge` and `pull` accept `keep_both_order_beside`: `keep_both_order` is then read from the entity each side's head
  binds at the smallest key under `{prefix}{beside}{entity_hex}/` (kept-version §3r.1); a `.merge-rule` record may
  carry it, with `keep_both_order` and `keep_both_fields`.
- `entity_core.protocol.bounds.MAX_CHAIN_DEPTH`, `CHAIN_DEPTH_BRAKE_CODE` and `Bounds.chain_depth_exceeded`;
  `ExecuteResponse.bounds_exceeded(request_id, message)`.
- `EntityTree.add_change_listener(listener)` and `ArmedRecords.end_at(path)`.
- `entity_handlers.revision.MERGE_RULE_PATH`, `MERGE_RULE_TYPE` and `RULE_RECORD_STRATEGIES`.

- `Peer.drain(deadline_s=30.0)`: core §4.0's close of every session the peer accepted, run before `stop()`, and
  `ExecuteResponse.session_closing(request_id)`, the refusal it answers with.
- **`local/files:get-request`**, which serves only the chunks of the blob the request's path holds, judged by this
  handler's own record of that path and never by a binding a caller can write. The `local/files/get-request` type is
  installed.
- `entity_handlers.type_handler.value_type_violation(value, type_name, ctx)`: a value judged against a registered type,
  as `validate` judges it.

- `entity_core.handlers.context.constraint_keys_declared(ctx, handler_pattern)`, the `constraints` keys a handler
  declares as a context resolves them (the empty set when it cannot), and `ExtensionContext.constraint_keys_for`, the
  resolver an extension receives.
- `entity_core.types.registry.bound_expression` and `recorded_expression`: the expression hash bound at a path, and the
  one `register` recorded for a handler.
- `system/handler` carries `expression` (see above). It is stored, and not yet part of the published
  `system/type/system/handler` definition.

- **A dispatch that may not open a connection.** Built as post-0.8.4 `-I` and `EXTENSION-NETWORK` §10.4; core 0.8.4.15
  and NETWORK 1.26 withdrew both, ruling that when a host dials is the host's own business. This peer keeps the mode
  as its own policy, and `no_open_connection` is this peer's code, not the protocol's; no other peer observes it. A dispatch marked
  `open_connection_only` reaches a remote peer only over a session that is already open, in either direction —
  including one the other peer opened to this one — and otherwise fails `503 no_open_connection` without dialing,
  writing a peer status or arming a retry. Every sub-dispatch it causes on this peer carries the mark, an
  extension's remote leg included; it is never sent, so a peer serving a marked request opens connections as it
  otherwise would. It is meant for work a timer starts. Set it with `EntityClient.open_connection_only()`, which
  returns a marked copy of a local client, `HandlerContext.marked_open_connection_only()`, or
  `execute(..., open_connection_only=True)` from a handler; nothing removes it. A marked `system/network:maintain-peer`
  with no open session is refused the same way and installs nothing.
- `entity_sdk.NoOpenConnection`, the error a marked dispatch with no open session raises, and
  `entity_core.peer.NoOpenConnectionError`, which `Peer.ensure_connected(..., open_connection_only=True)` raises.
- `Peer.issued_roots_for(identity_hash)`: every unrevoked root token this peer issued to an identity, whichever
  operation minted it, **expired ones included** — a clock that steps back makes an expired token valid again, so a
  withdrawal revokes it too. It reads the issuance records and also the authority this peer stores that rests on a
  token through `minted_under` (handler grants, policy entries and identity configuration, in this peer's own
  namespace), so a root whose record was dropped is still named while something built under it survives. An entity
  elsewhere that carries a `minted_under` field is not authority and is not read. It returns an `IssuedRoots`:
  `roots`, every root it could judge, and `unjudged`, a reason for each record or stored entry it could not read.
  **A withdrawal is complete only when `complete` is true**: revoke every root, then repair or remove each entry in
  `unjudged` and name again. One unreadable entry no longer hides every other root.

## [0.11.0] — 2026-12-03

_Protocol: Entity Core Protocol **0.8.4** (wire identifier `entity-core/1.0`, V7 §8.4). The detail of how this build
reached it: 0.8.3 (through revision **`0.8.3.33`**, whose delta over `0.8.3.32` is conformance
rows and pointer re-pins and moves no rule — `0.8.3.31`'s fold of the post-`0.8.3.30` B,
C and D lines and the eighteen extension revisions that carry the signature companion's items 1–60, among them
ATTESTATION 1.6, QUORUM 1.3, IDENTITY 3.12 and CONTINUATION 1.30; then `0.8.3.32`'s fold of **`POST-0.8.3.31-A`** (X-12,
X-2, X-10′, T-1b, and E7's ROLE code, with ROLE 2.6, ATTESTATION 1.7 and QUORUM 1.4) and **`POST-0.8.3.31-B`** (a path
is absolute iff it begins with `/`) — then **IDENTITY 3.13**, the fold of the **identity/attestation/quorum repair
set's §7.1–§7.9** (R-1 through R-6, §9.2's scoping, §7.6's stored `configure` record and its revocation cascade, §7.7's
single chain walk with §9.2 as step 4a, §7.8's `create_quorum` and §7.9's controller-cap index), and that repair set's
**§7.10–§7.15**, ruled and built ahead of their fold (cuts F, G and H; §7.10 and §7.11 as amended after cut F, §7.12
as amended after cut G), plus **`PROPOSAL-A-KEPT-VERSION-KEEPS-EVERY-BYTE-IT-NAMES-AND-A-CONFIG-DELETE-NAMES-ITS-PREFIX`
DRAFT 4** (H-1, H-2, H-5, H-6 and H-7; H-3 and H-4 not built) and CONTINUATION's E-14 ruling, and three post-`0.8.3.33`
proposals built ahead of their fold: **`-K`** DRAFT 3 with Amendments 1–4 (issuance records; the record checked after
revocation; a `nonce` on every runtime mint), **`-I`** DRAFT 1 (the sender checks only that
the target minted a presented credential), **`-P`** DRAFT 2 (a token a new mint replaces is revoked),
**`POST-0.8.3.39-B`** DRAFT 2's B1 (recording a fresh handshake token revokes every live one recorded for that identity; B2 left with `once`), **`0.8.3.40`'s removal of `once`** (§4.2b; `EXTENSION-ONCE` 0.1 is not built), **`0.8.3.41`** (its folded items were already built here), and four drafts built ahead of their fold: **`POST-0.8.3.41-A`** DRAFT 5 (the zero hash has one spelling; a present `expected_hash` never writes unconditionally; a zero value is a value; a value outside an enumerated set is not a default), **`POST-0.8.3.41-B`** DRAFT 10 (G1, G2, G4 and G7; G14, one 10 s bound over the whole establishment; R28; G6 waits), **`POST-0.8.3.41-C`** DRAFT 7 (F1, F2, F8, F9, G9 to G12), **`PROPOSAL-CONCURRENT-MAINTAIN-PEER-CALLS-ANSWER-AS-ONE-AT-A-TIME-AND-A-RELATIONSHIP-BEGINS-WHEN-IT-IS-ESTABLISHED`** DRAFT 1 (M1–M3), and **`PROPOSAL-AN-EMBEDDED-CAPABILITY-IS-WHAT-THE-REQUEST-CARRIES-AND-CREATOR-AUTHORITY-READS-NO-STORE`** DRAFT 1, then **`0.8.4`** as released (`0.8.3.42` with **`PROPOSAL-POST-0.8.3.42-A-BEFORE-ESTABLISHMENT-ONLY-AN-AUTHENTICATE-THE-RESPONDER-CAN-READ-IS-ANSWERED`** folded, DRAFT 9: a refused session must end within a declared time),
**`PROPOSAL-THE-PUBLISHER-CHECKS-THAT-THE-INBOX-S-PEER-MINTED-THE-DELIVER-TOKEN-AND-THE-INBOX-DECIDES-WHAT-IT-COVERS`**
DRAFT 2 with Amendment 1 (EXTENSION-SUBSCRIPTION 3.23, EXTENSION-INBOX 5.16), **`-M`** DRAFT 2 (a peer wildcard overlaps the peer it stands for), **`POST-0.8.3.37-A`** DRAFT 1 (at the sender, a
chain check that reads the clock is the target's), the content chunk-size proposal DRAFT 1 (C1, C3, C4), the frame-budget `deferred` proposal DRAFT 3 (D-1 through D-5, callers and responders), the type-block proposal DRAFT 1's `authorized_data_hashes` rule, the `DOMAIN-LOCAL-FILES` v1.6 proposal DRAFT 4's §11a
**L-1 and L-2** (with `APP-CONVENTION-FILES` F-2 and F-3) and
**`-L`** Amendment 3's first pass with
**`PROPOSAL-A-BINDING-ADMITS-ONLY-WHAT-ITS-CALLER-SUPPLIED-OR-COULD-ALREADY-READ`** DRAFT 3 Amendments 1–3 and 5 (a hash the caller
names is authority to nothing; Amendments 2 and 3 in part, see below; a failed liveness read ends nothing), REVISION 3.17's H-9, H-11 and H-12, the kept-version
proposal's §3f.4 and §3g.1 (a `fetch` cursor), and the live-`http` fence; wire identifier `entity-core/1.0`,
V7 §8.4). **No named exceptions**: §3.6b and v1.30's third authority ending are built (cut B, below)._

> ⚠ **This line names the fold, not the companion, for the first time.** DRAFT 18 and the core C/D lines are now folded
> text, so citing them as drafts would claim this build targets something that no longer exists as a draft. The
> repair set's §7 is still cited separately: it is built in all three reference implementations and **not** folded.

A minor bump, and it **is breaking**, at the wire, in authorization and in the Python API. *Breaking* is measured, as in
0.10.0, against what a peer on the other end of a socket observes (the protocol identifier, the handshake and channel
binding, and the `(status, code)` pairs a refusal carries), what a minted capability grants, the public Python API of
`entity-core`, `entity-handlers`, `entity-sdk` and `entity-cli`, and the `entity-core` CLI's commands and flags.
Internal module layout, docstrings and console rendering are outside it. The dated sections after this summary are the
full record, newest first.

### Changed in ways that can break an existing caller

- **A 0.10.0 peer cannot connect to a 0.11.0 peer, in either direction.** Entity Core Protocol 0.8.4 replaces the
  handshake: every connection runs inside a channel binding, the `hello` exchange and its nonce are gone, and
  `authenticate` carries a signed session proof. This peer speaks the `ecs` and `plain` bindings; it has no `tls13`
  binding. **What to do:** upgrade every peer you connect to — this one and any Go or Rust peer — to a build of 0.8.4.
- **A key has exactly one peer-id.** The second peer-id spelling is refused, and `entity_core.capability.peer_canon`,
  which rewrote it, is removed. **What to do:** re-issue any policy entry or capability that names a peer by the
  second spelling.
- **No handler receives a grant it did not declare.** The default self-grant every handler used to receive is gone,
  and `register` with no scope now grants nothing rather than everything. A handler runs its program only under its
  own grant. **What to do:** give each handler you register the scope it needs (`max_scope` and `internal_scope` on
  `PeerBuilder.with_handler`), including `system/tree` `get` over any program paths it evaluates.
- **The live `http` endpoint is fenced:** every POST answers `501 unsupported_operation`. `http-poll` is unchanged.
  **What to do:** connect over a channel binding instead.
- **EXTENSION-DURABILITY is retired.** `entity_core.protocol.durability`, `Execute.durability_request`,
  `ExecuteResponse.durability`, `ExecuteResponse.precondition_failed()`, `PeerBuilder.with_durability_policy`,
  `HandlerContext.durability_policy` and the `system/durability-*` types are removed, and the published
  `system/execute` and `system/execute-response` type definitions change hash. **What to do:** delete those calls; a
  received `durability_request` is ignored.
- **`once` is no longer part of the protocol.** It is now an unknown field and ignored, where it was refused
  `501 once_unsupported`. **What to do:** stop sending it, and do not rely on its replay guard.
- **Refusal codes moved.** Connect refusals follow §4.7's total order, the executing handler's own missing grant is
  `403 permission_denied`, and several other `(status, code)` pairs changed; each is listed in the dated sections
  below. **What to do:** re-check any caller that branches on a specific code.
- **Authorization is narrower in the revision and content handlers.** Client-mode `fetch` is authorized as `pull`;
  merge, pull, checkout, cherry-pick and revert need `put` on every path they write; the chunkers refuse sizes they
  cannot compute. **What to do:** widen the capabilities those callers hold, or narrow what they ask.
- **In-process API:** `verify_capability_chain` and `verify_request_integrity` take a required
  `holds_issuance_record` keyword, and `handle_connect_authenticate` and `handle_connect_renew` take the recorder.
  **What to do:** pass it, or `None` where the chain is checked in another peer's frame.

**A refused session ends within 12 s even if the other end stops reading (2026-12-03)**

- **A session whose `authenticate` is refused now ends within 12 s of the connection being accepted**, as 0.8.4
  requires. The refusal and the `CLOSE` were written with no time limit, so an initiator that sent a refused
  `authenticate` and then stopped reading could hold the session open indefinitely. Both writes now fall under the
  10 s pre-authentication deadline, and the drain after them under its 2 s.
- **A deadline that ends a session ends its transport even when unsent bytes remain.** The 10 s pre-authentication
  deadline and the unauthenticated-session bound used to close the transport in a way that waits for unsent bytes
  to be read, so neither could end a session whose other end had stopped reading. The transport is now reset in
  that case. When everything has been sent, it still closes normally.
- **The README now declares the session bounds** this peer enforces before and around authentication.

**Before a session is established, only the first `authenticate` is answered, and a refused one closes cleanly (2026-12-02)**

- **A refused `authenticate` is answered, and then the peer sends `CLOSE`.** The transport used to end with no
  `CLOSE`, which the initiator reads as a truncation. After its `CLOSE` the peer discards what the initiator sent
  behind the `authenticate`, one transport message at a time, until the initiator's `CLOSE`, the end of the
  transport, a malformed message, or 2 s.
- **Every refusal of the first `authenticate` closes the session.** One refused for a mistyped member or for a
  member a connect request may not carry used to leave the session open, and a second `authenticate` behind it was
  answered.
- **The bytes allowed before establishment (64 KiB) count the first `authenticate`.** They counted only the
  channel's own handshake, so an `authenticate` of any size within the frame bound was answered. The count runs
  through the end of the transport message carrying the `authenticate`'s last byte. Past it, the session ends with
  no byte sent.
- **Before establishment, a connect request that is not `authenticate` ends the session with no byte sent**, whatever
  else is wrong with it. A `renew` with a mistyped member was answered `400`, and an operation the connect handler
  does not implement was answered `501`. Both are still the answers on an established session.

**A hash read returns the hash itself, overlapping `maintain-peer` calls agree, and three handshake defects are fixed (2026-12-01)**

- **`tree:get` with `mode: "hash"` returns a `system/hash` whose `data` is the hash as a byte string.** It was a
  one-key map, `{hash: …}`, which is not that type. **A caller that read `data["hash"]` must read `data`.**
- **A dial's 10 s bound covers the whole establishment.** It was applied to each transport profile in turn, so a
  peer publishing several unresponsive profiles held the dialer for several bounds.
- **Concurrent `maintain-peer` calls for one peer answer as if made one at a time.** Calls that waited on a first
  connection attempt that failed answered `200`. They now answer `502`, as the first call does, and leave nothing
  behind. A relationship exists only once a call has connected and installed its graph, and calls that connect
  together install it once.
- **An empty `plain` message ends the session with no byte sent.** It was answered with a `400` and a `CLOSE`.
- **An establishing `authenticate` with a mis-filed `included` entry is answered `400 hash_mismatch`.** The session
  used to close with no answer.
- **An establishing `authenticate` carrying `author`, `capability`, `audience` or `expires_at` is refused
  `400 invalid_request`.** It used to establish the session. The same request on an established session was
  already refused.

**A request is judged on what it carries, and several restrictions no reading drops (2026-11-30)**

- **A request's capability chain is read only from the request itself.** Its links, the identities in it and the
  signatures over its links come from the request's `included`. A peer that happened to hold a link or a signature
  no longer admits a request that did not carry it, and a refusal no longer depends on what this peer's store holds.
  The same holds where an extension checks a capability embedded in written data: a continuation `install`, a
  subscription `subscribe` and a compute install. **A caller that relied on the peer finding its chain must now carry
  it.** The SDK's `subscription.subscribe` takes `carried=` for this.
- **`put` with `expected_hash: null` is a create-only write.** It overwrote the binding, which is the lost update a
  create-only write exists to prevent. The zero hash is exactly `0x00` followed by 32 zero bytes. Any other value that
  is not a well-formed hash is `400 invalid_params`, and a hash under a format this peer does not run is `400
  unsupported_content_hash_format`. Before, `h''` and shorter runs of zeros meant create.
- **A hash under a format this peer does not run is refused `400 unsupported_content_hash_format` where it is used**:
  a request's `author`, `capability`, and the addresses inside its chain. Before, it answered `401` or `403`. A hash
  that does not decode at all (a format byte with no digest) is malformed whatever its format byte.
- **Fail-open restrictions closed.** A delegation caveat of the wrong type (`no_delegation: 1`) denies the link; it
  delegated. `configure` writes only the policy entry its caller is authorized for; it wrote any. A grant entry
  carrying a constraint the target handler does not declare is skipped in listings and resource checks too, not only
  at dispatch. A handler declaring `max_scope: []` serves no one; it served its whole grant.
- **Empty values are values.** An `authenticate` declaring `hash_formats: []` or `key_types: []` is refused; it was
  read as the default. A `get` with an unknown `mode` (the empty string included) is `400 invalid_params`.
- **Before a session is established, only an `authenticate` is answered.** Any other frame ends the connection with
  no byte sent, not even a `CLOSE`. On an established session, a message that fails protection or is malformed also
  ends it with no byte. An `authenticate` with a malformed envelope gets its `400`; it got none.
- **`authenticate` with a grant token of the zero hash is accepted** and grants nothing. It was refused.
- **A failed handshake mint leaves the granter as it was.** If recording the new token fails, the token it would
  have replaced stays live and no record of the new one remains. Before, the old token was revoked first.
- **Outbound dials are bounded.** A dial gives up after 10 seconds from connect to a verified `authenticate`, and
  several requests waiting on one dial share its result. Before, one silent peer could hold every new outbound
  connection indefinitely. Closing a connection no longer waits forever on a peer that stopped reading.
- **Every signer a multi-signature root lists is checked**, whether or not enough signatures have already been counted.
  A root listing a signer under a hash format this peer does not run is `400 unsupported_content_hash_format`
  wherever that signer appears in the list. Before, it was refused when listed first and admitted when listed last.
- **A subscription is not ended by a storage failure.** When the check that its capability is still live cannot read
  what it needs, that notification is withheld, a `lost` marker with `storage_error` is recorded, and the next
  notification is checked again. Before, the subscription was ended. Only a revoked, expired or no-longer-held
  capability ends one. At startup, a subscription whose record cannot be read is not armed and is not deleted.
- **A handler registered under a caller's token stops when any link of that token's chain expires, or when the
  record of its root's issuance is gone.** Before, only the caller's token itself was checked for expiry.

**`once` is no longer part of the protocol (2026-11-28)**

- **An EXECUTE carrying `once` is executed, and the same request sent again is executed again.** Protocol 0.8.3.40
  removed `once`, so it is now an unknown field and ignored. This peer used to refuse it with `501 once_unsupported`,
  and with `400 invalid_request` when it came without `expires_at` or without `author`. A `once` that is not a boolean
  is ignored too, where it was refused `400`.
- **A `connect:renew` or `connect:ping` carrying `once: true` is served.** It was refused `400 invalid_request`.
  `author`, `capability`, `audience` and `expires_at` on a connect EXECUTE are still refused, as before.
- **`system/protocol/execute` no longer declares `once`, and `system/protocol/connect/hello` and
  `system/protocol/connect/authenticate` no longer declare `once_max_ms`.** This peer never sent `once_max_ms`.

**One identity holds one live handshake token, however its sessions interleave (2026-11-28)**

- **Recording a freshly minted handshake token revokes every live one recorded for that identity, in the same step**,
  at `authenticate`, at `renew` and at a dialing peer's grant. Two `authenticate`s racing for one identity can no
  longer both leave a live token. This already held at this peer, but only because nothing in that code path waited.
  It is now one step that cannot wait, and a test fails if that changes.
- **A handshake token is not delivered when the record of it cannot be written.** The write's refusal used to be
  ignored, so the token went out while the record still named the one it replaced, where a withdrawal could not find
  it. The authenticate or renew now fails, and the undelivered token is revoked.
- **`system/tree:put` refuses a `resource` naming more than one target (`400 ambiguous_resource`) or a pattern (`400
  malformed_resource`).** It wrote the first target, and bound a pattern such as `app/card/*` as a literal key, both
  with `200`. A `put` with no `resource` still takes its path from `params`.

**A response that reaches the frame budget defers the rest, and `missing` means only *not served* (2026-11-27)**

- **`fetch-entities` respects the connection's frame budget.** It sent every requested entity in one response, so a
  closure larger than a frame went out in a message the receiver had to refuse, and the pull could not complete.
- **What did not fit is listed in `deferred`, and the caller asks again.** `system/content` `get` used to put it in
  `missing`, which a caller is told to treat as terminal. `missing` now holds only hashes this peer does not serve for
  the request.
- **An entity larger by itself than the budget is listed in `missing` and `too_large`, and the response goes on.**
  `get` used to send it anyway, in a frame over the budget.
- **A small blob's inline chunks are sent as a prefix in the blob's chunk order**, so two identical requests carry the
  same chunks.
- `system/content/content-response` and `system/revision/fetch-entities-result` publish `deferred` and `too_large`
  as optional fields.
- **A compute subgraph installed with no sealed data hashes has no `authorized_data_hashes` member.** It was written
  as an empty list, which is a different entity from an absent one.
- **Four published types now match the specification's definitions.** `compute/error`'s `message` and
  `system/delivery-spec`'s `operation` are optional. `system/protocol/execute/response` lists `budget_consumed`.
  `system/peer` no longer lists a `peer_id` field, which the specification forbids. Only the published type
  definitions change; nothing this peer sends is different.
- The `system/validate/dispatch-outbound` conformance handler accepts `reentry_ancestors`, a delegated credential's
  parent links, so a check set can present a chain of more than one link.

**A result is delivered to the peer that asked for it, a renewal cannot be replayed, and a fetch that stops at the frame budget is finished by asking again (2026-11-26)**

- **A result requested with `deliver_to` another peer's inbox now reaches it.** The servicing peer judged the
  recipient's delivery token as though it were a grant of its own: a token naming no `peers` was bound to the local
  peer, and the delivery was refused before it left. A result delivery is now sent under the recipient's token, which
  the recipient checks on arrival, and spends no handler grant. It is still refused at the sender when the token was
  not minted for this peer by the peer whose inbox it names.
- **A registry `renew-request` carries the same replay defence as `register-request`.** A renewal missing `nonce` or
  `issued_at` is `400`, and one reusing a nonce already seen for the binding's peer is refused, so a captured renewal
  cannot keep a binding alive past its registrant's intended lapse.
- **A binding's `transports` must be byte strings.** `register-request`, `bind` and `update-transports` refuse an
  element that is not a bare `system/hash` with `400`; an inline endpoint map was stored as given.
- **A caller finishes a fetch whose answer was cut at the frame budget, and stops on an entity too large for the
  connection.** `pull` and `ensure_closure` already asked again for whatever their store still lacked, so a `deferred`
  hash is fetched on the next round. An entity listed `too_large` is no longer asked for again on the same connection:
  `pull` answers `502 entity_too_large` and `ensure_closure` raises the same code, where both used to end as
  *missing* or as a retryable `503`. The SDK's `fetch_entities` result now carries `deferred` and `too_large`.
  py's own responders do not defer yet; that is the next step, and it waits for every implementation's callers.

**A synced folder binds the person's file record, an unchanged file is not a write, and a continuation runs only on its armer's own authority (2026-11-25)**

- **Local files bind `app/files/file`** at a mapped path: its bytes, its size, a media type only where the writer
  declared one, and the writer's time. The record no longer carries the disk's path, a `written` flag or a media type
  guessed from the file's extension, so one file has one record on every device that holds it. `local/files/file`
  remains the shape of a `read` or `write` result and is never bound. A sync write is taken to disk from an
  `app/files/file` only.
- **A sync write that arrives just after a local save or read of the same file now lands.** For five seconds after
  this peer's own `read` or `write` at a path, every incoming change there was skipped and never retried, so the
  person's file kept its old bytes. Only the echo of this peer's own write is skipped now.
- **A sync write of a file's own bytes, cut a different way, no longer rewrites the file.** The cached hash of a file
  on disk is now used only under the chunking it was computed at.
- **Reading or saving a file whose bytes have not changed binds nothing.** The comparison chunks the bytes the way the
  bound record's own blob was chunked, never at a local default, so the record and its `modified_at` stay put and a
  replica sees no change that nobody made.
- **A continuation's `dispatch_capability` must be the armer's own**, or granted to this peer by the armer. A token
  granted to anyone else is refused at install, `403 capability_denied`, whatever the target. It used to install when
  its target was computed from the result or was a remote peer, or when someone the armer had delegated to granted it
  to this peer.
- **The armer's own token now installs at a local target.** It was refused there, on a reading of the continuation
  extension's grantee rule that applies to a remote target only.

**A forward step's own failure reaches its `on_error`, and `on_error` is delivered under the step's own authority (2026-11-25)**

- **A forward continuation with `on_error` is told when its own dispatch is refused** (EXTENSION-CONTINUATION 1.33).
  A target answering `403` used to produce neither an `on_error` delivery nor a lost-error marker. It now delivers one
  `system/inbox/delivery` carrying the target's status and result, and the step is still counted and advanced.
- **An `on_error` delivery runs under the continuation's `dispatch_capability`.** It used to run under the
  continuation handler's own authority, which could write any inbox on the peer, so a continuation could name an
  inbox its installer had no right to deliver to.
- **An `on_error` delivery that is answered with an error binds the lost-error marker**, as one that fails to send
  already did.

**A synced file is written even when the incoming blob's chunk size cannot be computed, and a dialer grants the peer it dials (2026-11-25)**

- **A local-files sync write is no longer dropped.** When the incoming blob declared a chunk size the file could not be
  re-chunked at (for example `0`), the re-check raised and the file never received the synced bytes. A re-check that
  cannot run now counts as *changed*, and the write goes ahead. The re-check also uses the blob's own `chunking`, so a
  fixed-size blob of bytes already on disk is no longer rewritten on every event.
- ⚠ **Breaking: the chunkers refuse sizes they cannot compute.** FastCDC refuses `target_size` outside
  `4 ≤ target_size < 2^62`, and fixed-size refuses `chunk_size < 1`, with `ValueError`. FastCDC's `bits` is now exact
  for every size.
- **A peer presenting a credential another peer minted no longer judges it by its own clock.** `max_delegation_ttl` is
  measured from the link's own `created_at` at the sender. The receiving peer still applies the clock bound.
- **A serving peer that dials sends `authenticate.grant`**: its grant to the peer it dials, from the same assembly and
  the same one-token-per-remote slot as every other handshake grant. The dialed peer installs it as that connection's
  authority to call back. A dialer whose floor is empty sends none.

**A history serves and admits only what its principal may read, and every binding a version operation writes is the caller's to `put` (`-L` Amendment 5, `PROPOSAL-A-BINDING-ADMITS-ONLY-WHAT-ITS-CALLER-SUPPLIED-OR-COULD-ALREADY-READ` Amendment 2 §14.1, EXTENSION-REVISION §9.5, `-M` Amendment 1, ROLE 2.10):**

- **A root wildcard's exclude binds.** A grant of `/*` except `/*/secret/*` no longer admits the pattern `/*`
  (`after_peer("/*")` is `*`).
- **A trie node is served only to a principal who may read every binding beneath it.** A node mixing readable and
  unreadable bindings is answered as not held. A partial reader can no longer follow a whole history by transfer.
- **`pull` and client-mode `fetch` admit the trie of every version the new reference reaches**, ancestors included,
  before writing it. A transfer that cannot complete an ancestor's trie writes nothing and answers
  `502 incomplete_fetch`.
- ⚠ **Breaking: client-mode `fetch` is authorized as `pull`**, and is refused `403` before any outbound act under a
  `fetch`-only grant. **`remote` on `pull` and `fetch` must be a peer id**, and `400 invalid_params` otherwise.
- ⚠ **Breaking: merge, pull, checkout, cherry-pick and revert need `put` on every path they write**, in the tree's frame.
  If one path is denied, the whole operation fails with `403 capability_denied` before head or any binding moves. A path
  the operation leaves as it is needs no `put`.
- **A pull's merge step is checked as `pull`.** A pull-only grant merges; it was refused the first time there was
  anything to merge.
- **`unassign` writes the token's revocation marker before it removes the assignment.** A failed marker write now
  leaves the assignment and its linkage entity in place for the next `unassign`.

**A subscription delivers under the subscriber's deliver token, and the inbox's peer judges it (EXTENSION-SUBSCRIPTION 3.23):**

- **`subscribe` checks where the deliver token came from, not what it covers.** The peer the delivery uri names must
  have minted it for this peer: its chain verifies to a single-signature root that peer granted, and its leaf
  grantee is this peer. Otherwise `403 deliver_token_insufficient`, before the subscriber-in-chain check. A token is no
  longer refused at subscribe for its handlers, resources, operations or expiry. That check matched resources in this
  peer's frame instead of the token granter's, so it refused a correctly written token.
- **Every notification presents that token.** A remote delivery is sent under it, where it used to ride the
  connection's grant. A delivery into an inbox on this peer is verified as an arriving request would be (chain,
  root, validity, revocation, coverage in the granter's frame), under the subscription handler's own grant as the
  ceiling. It used to run under a full-access grant with whatever operation the subscriber named. So a remote
  subscriber could write notifications into any inbox on this peer, or drive another handler, with a token it minted
  itself.
- **A result delivered to a local inbox by a request's `deliver_to` is verified the same way** (EXTENSION-INBOX 5.16).
- **Every delivery that fails terminally binds its `lost` marker** (§4.7): a refusal, a transport failure, a limit
  reached, a rate-limited drop, an expired token, or the subscriber's capability ending. The engine bound none: its one
  binder raised before writing. The engine is not notified of its own markers.

**A replaced handshake token is revoked (core `-P`):**

- **When an authenticate, a `connect:renew` or a reciprocal grant mints a fresh token for a remote that already holds
  a live one, the old token is revoked** and is refused `403 capability_revoked`. A remote therefore holds at most one
  live handshake token from this peer. Before, the slot that names it was overwritten and the old token stayed live,
  indefinitely if its policy entry set no lifetime. The dialing side now reuses and records its reciprocal grant in
  the same slot. A holder must adopt the token a renewal returns.
- **`connect:renew` hands back the held token when policy is unchanged**, as authenticate does (§4.2's reuse rule:
  same scope, active format, unrevoked, recorded, more than half its lifetime left). It minted fresh on every call, so
  with the rule above every renewal revoked the token its holder was still using, and every delegation rooted at it.

**A peer builds on, signs and serves only a root it computed:**

- **The published-root republisher seeds only from the root this peer last published**, and `seq` and `predecessor`
  chain from that root, never from whatever is bound at `system/peer/published-root`. The manifest route and the
  live closure scope serve only this peer's own root. A principal allowed to write that path chose the base the peer
  then signed, and the closure it served.
- **The tree root tracker builds only on the root it wrote** at `system/tree/root/*` and repairs any other binding at
  once from the live tree. Two spellings of one tracked prefix share one root, and disabling one no longer removes
  the other's.

**A carried hash is verified under the format it declares, at two more sites (§1.8):**

- **`system/validate/dispatch-outbound` sends a presented capability under the hash it carried.** It re-hashed the
  capability and its signatures under this peer's home format, so on a peer whose home differs from the caller's the
  capability had an address no signature targets, and every re-entry was refused `403`.
- **REGISTRY `set-resolver-config` accepts a config whose claimed hash verifies under its own format.** It compared
  the claim with a hash computed under the home, and refused every such caller `400 invalid_params`.
- **`get-resolver-config` returns the stored config under the hash it was written with.** It rebuilt the result from
  the config's data, so a peer whose home differs from the writer's read the config back under a hash nobody wrote.

**A missing principal is never the owner (core `-C` Amendment 1):**

- **An absent capability no longer reads as the peer's own act, at any of eleven handler sites.** A dispatch now
  carries an origin, *a caller's request* by default or *the peer's own act* when the peer started it. With no
  capability and no peer-own mark it has no authority: `403 capability_denied`, refused by the in-process dispatcher
  before any handler runs and again at each site. Before, an absent capability was enough to serve the store
  unscoped: CONTENT `get`, LOCAL-FILES blob admission, REVISION's history readers, TREE `diff` and `merge`, and the
  subscription disclosure verdict. It also minted unbounded grants at IDENTITY and CAPABILITY `configure` and
  HANDLERS `register`. The wire refuses an absent capability, so this was reachable only in-process.
- **A presented capability that does not decode refuses at the four sites that read it as absent** (REVISION, TREE,
  IDENTITY `configure`, CONTENT `get`).
- **REVISION `config` and `merge-config` refuse an operation that serves no principal** before their first write
  (the kept-version proposal's §3f.5, H-13).

**A received entity keeps the hash it arrived with (§1.8):**

- **A capability chain a caller carried is stored and looked up under its own hash**, not re-hashed under this peer's
  home format. On a peer whose home format differs from a connection's, a subscription's delivery token, a
  continuation's dispatch capability and a kept chain's links were stored at an address the caller never used, so
  each later lookup failed closed. `capability:delegate` also returned its parent under that second address. A claimed
  hash is kept only when it verifies under the format it declares.

**Local-files reverse write admits only what its writer could place:**

- **A tree write that places a file entity under a mapped folder writes the file only when the writer supplied the
  blob and every chunk in that write, or can read their bindings in `system/content`.** It used to write any blob
  the peer held. The peer's own writes still admit what it holds. A tree write that copies a synced file to another
  path now needs the blob supplied or readable.

**A relay's last hop is an inbox delivery it authors (EXTENSION-RELAY §3.1.1):**

- **When the destination declares an inbox for relayed requests, the relay delivers the request as a
  `system/inbox:receive` it authors**, under the grant the destination gave it, with the request's bytes unopened in
  `included`. The destination then runs it by carried admission. It used to write the originator's request onto its
  own session. A refusal is returned as that hop's answer and is never stored for later. A destination with no
  declared inbox still gets the request directly.

**A carried request deposited in an inbox is executed (EXTENSION-INBOX §3.2a):**

- **A `system/inbox/carried` deposit is admitted and run as its author's request**, once, before the deadline its
  author signed, with its own capability verified as on a direct request. It used to be filed as ordinary mail.
  The depositor is answered `202`. A refusal is delivered to the request's `deliver_to` under its own
  `deliver_token`. A wrapper not signed by the author is `401 authentication_failed`, and a repeat is
  `409 duplicate_request_id`.

**A peer whose home format is not SHA-256 now speaks the connection's format, not its own (§4.5a):**

- **Every authenticated request such a peer sent on a SHA-256 connection was refused `401 authentication_failed`.**
  The request root went out under the connection's format, but its signature covered the root re-hashed under the
  peer's home format, so no receiver could verify it. The signature now covers the root's own hash.
- **Responses and their signatures are authored under the connection's active format** (§4.5a item 1); they were
  authored under the home. So are outbound EXECUTE framing, keepalive replies, and a token `capability:request` mints
  for a remote caller. `capability:delegate` mints under its parent's format, so a chain stays in one format.
- **`authenticate` is authored at the SHA-256 floor, its EXECUTE root included** (§4.5a item 1b); only its params
  were. A peer with a SHA-384 home was refused by any peer enforcing §4.7 step 4.
- **An `authenticate` authored under a supported format other than the floor is refused `400 invalid_request`**
  (§4.7 step 4), after step 3's `409`. It was accepted.

**A grant is read one way: four confidentiality holes close, and a stored subscription is never its own authority:**

- ⛔ **SECURITY. A planted subscription record was re-armed at restart at the level it claimed.** Loading checked a
  record's slot and shape, then armed its stored `disclosure` verbatim, so a principal able to write a subscription
  slot could claim `hashes` beside any capability hash and receive every change under the pattern, with payloads,
  after the next restart. Load now re-decides from the stored capability: it must be held, verify, be live, name the
  subscriber as its grantee and grant `subscribe` over an absolute pattern, and the narrower of the stored and the
  re-derived level is armed. `subscribe` now stores its pattern in absolute form.
- ⛔ **SECURITY. REVISION `diff` returned the hash of every changed path, whatever the caller's `exclude`**, and `status`
  counted and named excluded paths. Both now answer per path. `log`, `fetch`, `fetch-diff`, `diff`, `find-ancestor`,
  `status` and `branch`/`tag` `list` refuse `403 capability_denied` to a caller without `get` on the prefix itself,
  before reading anything.
- ⛔ **SECURITY. REVISION `branch` and `tag` `create` with no source returned the history's head to any caller**, so a
  caller refused `branch list` and `status` could still learn the head by creating a reference. `create` is still not
  read-gated, but it answers `version` only to a caller with `get` on the prefix.
- ⛔ **SECURITY. A LOCAL-FILES content-mode `write` reassembled any blob this peer held**, so `write` could copy another
  principal's content into a readable file. The blob and each chunk it lists are now admitted only when supplied or
  bound in `system/content` where the caller may `get`; otherwise `404 content_not_found`.
- ⛔ **SECURITY. COMPUTE resolved any compute-typed entity bound at any path**, a by-hash read of every literal and
  result the peer held. It now resolves one only when supplied, created by the evaluation, sealed, or bound where the
  evaluating grant may `get`. ⚠ **Breaking for entity-native handlers:** a handler evaluates under its own grant, its
  program included, so a handler registered without `system/tree` `get` over its program's paths no longer runs it.
  `PeerBuilder.with_entity_native_handler`'s docstring said a missing `internal_scope` meant full access; it has meant
  an empty grant since handlers stopped receiving a default self-grant.
- **Subscription notifications have two disclosure levels, `hashes` and `event`**; the `paths` level is removed, and a
  notification carries `uri` only at `hashes`. The level is decided under the subscription handler's own declared
  serve bound (`system/tree` `get` on `/*/*`), the same bound its `include_payload` read uses.
- **REVISION `fetch` takes `frontier`**: the walk starts at each listed version (each must be in the prefix's history,
  else `404 version_not_found`). *Behind `since`* is now `since` and every ancestor of it by any parent, and `has_more`
  is exact. `pull` follows the frontier at the caller's `depth` with no page cap, and refuses `502 incomplete_fetch`
  when a page adds nothing.
- **REVISION codes:** a re-resolve is `404 no_conflict` (was `conflict_not_found`, and was asked after `resolved`); a
  name in a version slot that resolves to nothing is `404 version_not_found` (was `ref_not_found`, not a defined code).
- **A SHA-384 peer reuses its connection capability on reconnect.** It minted a fresh one on every handshake, because
  the check for a cached capability's hash format ran before the connection's format had been negotiated, and so saw
  SHA-256. A cached capability is still never reused across a format change.
- **A SHA-384 peer reads http-poll content addressed in another format.** An entity fetched by its SHA-256 hash was
  re-hashed under SHA-384 after verification, so a registry binding's signature was never found and a peer-issued name
  did not resolve. A fetched entity now keeps the hash it was verified by, and a body addressed under SHA-384 can be
  verified at all.
- **An unheld leaf entity at TREE `extract` or REVISION `fetch-diff` is `502 incomplete_walk`**, carrying the leaf as
  `missing_hash` and the trie node that names it as `declared_by`. Both used to omit it and return a shorter bundle
  that still verified. `fetch-diff` checks only the leaves it would carry, so the error never names a hash bound only
  where the caller may not `get`.

**A hash the caller names is authority to nothing (`-L`), a merge is one version, and a revoked token stays revoked across a restart (`-K` DRAFT 3):**

- ⛔ **SECURITY (data loss). A REVISION merge, cherry-pick or revert recorded one version per binding, some of them
  recording deletions** (H-11). Each applying write fired auto-version, and each intermediate version's diff against
  the merged one bound deletion markers for the paths not yet applied; head ended on the last of them. These operations
  now apply with auto-version suppressed for their own prefix only, record `system/revision/{H}/applying` first, advance
  head once after the last binding, and an unfinished apply is completed at start and before any operation on the prefix.
- ⛔ **SECURITY (read). A hash the caller named was served because this peer held it** (`-L`). Now admitted only if
  supplied in the request or readable from an anchor the request names, and a refusal is byte-identical to *not held*:
  - CONTENT `get` serves a hash only as bound under the namespace it names;
  - COMPUTE admits a request-named closure's env and bindings only if supplied or readable;
  - CONTINUATION `install` takes its dispatch capability only from `included`;
  - TREE `diff` and `merge` admit a snapshot only as supplied or as the caller's current snapshot of a prefix; `merge`
    admits each leaf and interior node by supplied, already bound or readable, persists nothing on `dry_run` or a
    refusal, and persists the whole bound set before the first binding; a conflict's `existing_hash` goes only to a
    caller who may `get` the target;
  - REVISION admits a named version only from the prefix's head, branches, tags or remote-tracking references, serves
    `fetch`, `fetch-entities` and `fetch-diff` per path, fetches a node it holds for someone else rather than skipping
    it, and `fetch` with `remote` records `remotes/{peer}` only after the whole trie has arrived;
  - `find-ancestor` requires `prefix`. **SDK break:** `find_ancestor` is now `RevisionClient.find_ancestor`;
  - HISTORY rollback tells a put-only caller nothing a never-bound hash would not.
- ⛔ **SECURITY (subscriptions).** The subscription pattern was read from `params`, which no authorization covered, so a
  caller subscribed to any path; it is now the request's resource. The subscription matcher was its own, matching
  `/P/secret` under `/P/secret/*` and every peer under `*`; it is now the core matcher. A notification now carries a hash
  only to a subscriber who may `get` it and a path only to one who may `get` or `list` it, and stops when the
  subscriber's capability is no longer live. Only what `subscribe` bound at `system/subscription/{id}` is re-armed.
- ⛔ **SECURITY (authority).** `patterns_overlap` gains the peer-wildcard arm (`-M`): five grant shapes that admitted an
  excluded path no longer do. A marker write that did not land no longer reports a token revoked; a store failure in a
  revocation read is `500 storage_error`, never *not revoked*, and on the wire it is answered rather than dropped. A
  presented capability that does not decode is refused, never treated as the peer's own act.
- **`-K` DRAFT 3.** The issuance-record check is its own step, after revocation: an expired link answers
  `capability_expired` and an out-of-scope revoked root answers scope's code whether or not the root's record is held.
  Every token minted at runtime, roots and the children this peer delegates, carries a 16-byte `nonce` the minter
  chooses, so a post-restart root never reproduces a pre-restart one.
- **EXTENSION-TREE §3.8 R1.** A trie node that does not resolve is `502 incomplete_walk` with `missing_hash` and
  `declared_by`, never a shorter answer; tree put and remove no longer rebuild over an empty subtree.
- **REVISION 3.17.** Conflicts carry `caller_side` (H-9); `pull` reads every page (H-12).
- A deliver token this package mints names handler `system/inbox`, so this package's own subscribe accepts it.

**Losing state never widens authority (`-K`), the sender stops judging the target's credential (`-I`), and live `http` is fenced:**

- ⛔ **SECURITY (authority). A token revoked before a restart was honored after it.** This peer keeps its key and,
  by default, holds its tree in memory, so a restart lost every revocation marker while every signature still
  verified. Every root this peer signs is now recorded at `system/capability/issued/{hex(h)}` before it is delivered,
  and root trust refuses a root with no record `403 capability_denied`. Recorded:
  - the handshake and `renew` tokens (a held token is reused only while its record is held);
  - the reciprocal grant;
  - `capability:request` tokens;
  - CONTINUATION's servicing `deliver_token`;
  - ROLE-derived roots;
  - IDENTITY's controller capabilities;
  - the network extension's lifecycle `deliver_token`;
  - handler grants.

  A record that cannot be written fails the mint with `500 storage_error` (or `507 storage_full`), and nothing is
  delivered. A record never un-revokes: a revoked root stays `capability_revoked`.
- **BREAKING (in-process API).** `verify_capability_chain` and `verify_request_integrity` take a required
  `holds_issuance_record` keyword; `None` relaxes the record check and is legal only where the chain is checked in
  another peer's frame. `handle_connect_authenticate` and `handle_connect_renew` take the recorder too.
- **`-I`.** On an outbound sub-dispatch, a credential the target minted for this peer relaxes the peer-scope check
  when its chain verifies, its root is the target's and its leaf names this peer. Its own scope, expiry and
  revocation are no longer judged at the sender; the target judges them.
- **A remote peer's error code reached the caller of a sub-dispatch as `None`**, and its message as empty. Both are
  now carried.
- **BREAKING.** **The live `http` endpoint is fenced.** Every POST answers `501 unsupported_operation`, whatever its
  operation, and no live `http` profile is advertised. Landed text defines no handshake for it. `http-poll` is
  unchanged.
- **A `tree:put` removal whose change cascade halted answered `200 {removed: true}`.** It now answers `207` with the
  binding change kept, as a halted write does.
- **A connection refusal with any status but 401 or 409 was sent as `400`**, including the handshake's `403
  capability_revoked`. The status the refusal names is now the status sent.

**`-K` DRAFT 2:**

- **A revoked root whose record was dropped answered `capability_denied`.** The record check runs in the chain step,
  which comes before revocation. A root with no record whose chain carries a held revocation marker on any link now
  answers `403 capability_revoked`, on the wire and for authority a handler holds. A root with no record and no
  marker is still `403 capability_denied`.
- **Records end.** A record whose root expired more than the clock skew allowance ago is dropped when the peer is
  built and every ten minutes while it listens. A root with no `expires_at` keeps its record, and so does a record
  whose token this peer cannot read.
- **A store read that fails is `500 storage_error`**, never a shorter listing (DRAFT 2 §11.1). The in-memory tree
  cannot fail a read partway, so nothing raises it today. A backend that can raises `StoreReadError`, and the
  dispatcher answers it, and any other `StorageError`, with its own status and code instead of `500 internal_error`.
- **In-process API.** `verify_capability_chain` takes `link_is_marked`, read only when a root's record is missing.
  `IssuanceRecordError` is now a subclass of `entity_core.storage.errors.StorageError`.

**EXTENSION-DURABILITY is retired** (deprecated and archived upstream; no conformance check drives it):

- **BREAKING.** `Execute.durability_request`, `ExecuteResponse.durability`, `ExecuteResponse.precondition_failed()`,
  `PeerBuilder.with_durability_policy`, `HandlerContext.durability_policy`, the `system/durability` advertisement and
  the three `system/durability-*` types are removed, with `entity_core.protocol.durability`. A received
  `durability_request` is an unknown member and is ignored. The published `system/execute` and
  `system/execute-response` type definitions each lose a field, so their content hashes change.

**Stabilizing on 0.8.3.33 — five landed-text defects:**

- ⛔ **SECURITY (authority). A capability a handler held was spent without being verified.** A capability named by a
  `compute/apply` expression, or passed as an override to the SDK dispatcher, reached a local sub-dispatch that checked
  its scope and nothing else. A revoked capability, an expired one, or a record with a `grants` field that nobody
  signed therefore authorized the dispatch, within the handler's own ceiling (core §6.8 *Capability validity*). Both
  sites now verify the chain, every signature, expiry and revocation first, through the same function the
  continuation extension already used for its stored `dispatch_capability`. A capability for a target on another peer
  is still left to that peer to verify.
- ⛔ **SECURITY (authority). `system/capability:revoke` called in-process with no caller capability wrote the marker
  unchecked.** §6.2 requires the caller to hold a capability covering `revoke` on the marker path, and no capability
  covers nothing. It is now refused with `403 capability_denied`.
- **`revoke` no longer unbinds the revoked capability's storage path** (§6.2: *"It unbinds nothing"*). The path is an
  index an operator lists to find what they issued, and removing it revoked nothing the marker did not already revoke.
  The peer's internal revocation flows now write the same marker shape as `revoke` — `token`, `revoked_at` and an
  optional `reason` — and no longer add `revoked_by` or `expires_at`.
- **Deleting a configured auto-version path now records a deletion marker** in its revision history (REVISION
  auto-version), as the text requires.
- **`pull` now passes the caller's per-call merge rule to the merge it runs** (kept-version DRAFT 4 H-7). A per-call
  `deletion_resolution` was dropped. A per-call `strategy` or `deletion_resolution` outside the allowed values is now
  refused with `400 invalid_strategy` by both `merge` and `pull`, and `pull` refuses before it fetches anything.

**Cut H — nothing revives, a synced revocation ends the capability, and a walk counts only what the verifier accepts (identity repair set §7.14, §7.15). Track T8:**

- ⛔ **SECURITY (authority). The anchor quorum's revocation of a key handoff did not stop the new key holding the
  controller role.** The walk that decides who holds a role counted a statement by its shape, signature and liveness,
  and never asked whether an authority had revoked it. So after the quorum revoked a handoff, the new key kept its
  capability, while every certificate it signed was refused. Every walk now counts a statement only where the
  verifier's own link check accepts it, including that authority-revocation step and the operational-key confinement
  rule (§9.2). A handoff to a confined key no longer moves the role either.
- ⛔ **SECURITY (persistence). A revocation that arrived by sync ended no capability.** Only a revocation made through
  this peer's own `revoke_attestation` ended the capabilities it named. Now, at every write that settles incoming
  identity statements, the peer checks each controller capability it granted and ends any whose chain carries a
  revocation that counts. A revocation that does not verify ends nothing, and one that only starts to count at a later
  write (for example once its signature arrives) is acted on at that write.
- ⛔ **SECURITY (persistence). A recovery or retirement of a handoff gave the role back to the key that handed it
  off** (§7.12 rule 1 as amended). A quorum that does not know which key leaked recovers the end of the chain, so
  reviving the earlier key could return the role to whoever stole it. An ended handoff now still counts as having
  moved the role; only a revocation of the handoff undoes it.
- **A certificate with a good chain no longer fails because a revoked chain was tried first.** Verification took the
  first chain the search found and then checked its links, so the answer depended on how the statements' hashes
  sorted. It now searches only through links the verifier accepts. `chain_link_invalid` is gone; such a certificate is
  refused as `chain_to_quorum_not_found`.
- **Certificates signed by a handed-off or recovered key now verify.** The chain search looked only at
  `identity-cert` statements, so a key that held its role through a handoff or a recovery had no chain. It now
  follows both. A retirement is deliberately not followed: it ends a role and grants nothing.
- **ROLE's `recognize-on-attestation` now uses the identity verifier** (§7.14 item 5). Its own search missed handed-off
  keys, recovered keys and sub-controllers. An agent is recognized when its certificate verifies through a chain that
  ends at this peer's trusted quorum, or at the quorum of a contacts entry it holds.
- **A recovery now counts as one of the quorum's own statements when deciding whose a key is** (§7.14 item 2). Without
  that, the quorum could not recover its own recovered controller a second time at its own agents once another quorum
  held a contacts entry for that key.

**Cut G — a handoff moves the function (identity repair set §7.12, with §7.10 and §7.11 amended). Track T8:**

- ⛔ **SECURITY (persistence). After a key handoff, the old key kept its controller capability and the new key got
  none.** Every place that asks "who is this quorum's controller now" looked only at the quorum's own statements, and a
  handoff is signed by the old key, not by the quorum. So after a graceful roll the old key kept its capability, stayed
  the resolved controller and kept anchoring the identity, while the new key held nothing at the identity's own agents.
  One walk now answers that question for every reader. It follows each controller statement through its handoffs, and
  the key at the end of each chain is the controller. A handoff, whether it arrives by sync or is created locally, now
  ends the old key's capability and issues one to the new key.
- **An ending reaches every key a handoff passed the role to.** A recovery, retirement or revocation of a controller
  statement now also ends the capabilities of every key that statement was handed off to. A key that still holds the
  controller role through another statement keeps its capability. A contact's endings end nothing here.
- **A handed-off key's capability expires no later than the statement it was handed off from** (§7.10 amended): the
  earliest expiry anywhere in the chain bounds it.
- An agent certificate the old key signed still binds in `configure` after a handoff. A handoff keeps the old key's
  past signatures valid.
- The unused identifier for an agent capability (`maybe_issue_local_cap`) is removed, along with the dispatch row the
  text struck (§7.13 item 2).

**Cut F — a controller cap lives exactly as long as its controller (identity repair set §7.10, §7.11). Track T8:**

- ⛔ **SECURITY (escalation). A contact's controller cert, synced in with its quorum, was minted this peer's
  `controller_grants`.** The arrival mint checked only that the cert's `attesting` was *some* quorum the peer held, and
  never compared it with `trusts_quorum` (IDENTITY §3.2). It now mints exactly when `configure` would: for a controller
  cert, or a recovery of one, that is live under this peer's own anchor.
- **A controller cap ends no later than its cert** (§7.10). Before, a cap minted as the peer's own act had no
  `expires_at`, so it stayed presentable after the cert expired. Where one cap stands for several live certs of a
  controller, the latest expiry bounds it.
- **A recovery of the anchor's controller ends every cap the superseded key holds** and mints one for the new key
  (§7.11). Before, the compromised key's cap stayed presentable.
- **`configure` no longer revokes any cap** (§7.9 rule 3). It marked the slot cap of each controller that was not live
  under the new anchor, which the text rules out. Withdrawal is `system/capability:revoke` (core §6.2 CAP-4).
- §9.2's step 4a places a statement by its tier path, then a lifecycle event's target, then `mode` (IDENTITY 3.13).
  Before, it took the first binding found anywhere, which let a `public` cert bound only off-tier through.

**Cut E — the peer names every controller cap it granted (identity repair set §7.9). Track T8:**

- ⛔ **SECURITY (revocation). A controller cap a replaced `peer_config` minted escaped every cascade** (repair set §7.9).
  Both cascades found caps through the one-per-controller slot, and a later `configure` binds over the earlier cap
  without revoking it. So revoking the earlier caller's token, or the controller's own cert, never reached that cap, and
  a caller with no `expires_at` left it presentable for ever. Every controller cap is now also named in an index with
  the link it was minted under. `revoke_attestation`, a retirement, and a revocation of a record's link all read that
  index, whichever record is bound now.
- **A controller cap minted in the same millisecond as one it would reproduce takes a later `created_at`.** Before, a
  re-mint after a revocation in the same millisecond reproduced the revoked cap, which locked the controller out. Two
  records with the same terms in one millisecond minted one cap, which either record's revocation ended for both.
- A repeat of the same `configure` under the same capability rebinds the cap it already granted, rather than minting
  another.

**Cut D — the chain check, the trust anchor's one writer, the revocation cascade and the path rule (identity repair set
§7.6 item 4, §7.7, §7.8; `POST-0.8.3.31-A` DRAFT 3 E7; core §1.4 as ruled). Track T8:**

- ⛔⛔ **SECURITY (denial of service). IDENTITY's chain check recursed without bound on a pair of mutually-authorizing
  certs** (repair set §7.7). Cut B's fix kept completed verdicts but still verified each link in full, which walked that
  link's chain again; two certs that each authorize the other's `attesting` re-entered the outer one, and both raised
  `RecursionError`. Step 5 now walks once and checks each link by steps 1–4 only; a statement re-entered while its own
  verification is in progress does not verify there.
- ⛔⛔ **SECURITY (escalation). A path whose first segment looked like a peer id was read as absolute** (core §1.4, as
  ruled): a permission checked at `/{local}/{X}/a` wrote at `/{X}/a`, this reader's cached view of X. A path is now
  absolute iff it begins with `/`. The §3.5 signature-pointer builder, the inbox target resolver and ROLE's path parser,
  which relied on the old reading, are fixed with it, and a gate refuses the shape.
- ⛔ **SECURITY (revocation). A controller cap minted for a caller with no `expires_at` outlived that caller's revoked
  token** (repair set §7.6 item 4). Revoking `peer_config`'s link now revokes the caps minted from that record, however
  the revocation marker is bound.
- ⛔ **SECURITY (escalation). `identity:create_quorum` set a fresh peer's trust anchor** (repair set §7.8). It now writes no
  `peer_config`; only `configure` sets `trusts_quorum`.
- **ROLE's RL2 refusal is `403 scope_exceeds_authority`** (DRAFT 3 E7), at `assign` and `define`, the code every other
  mint at a caller's request answers. `assigner_authority_insufficient` is no longer emitted.

**Breaking:** `create_quorum` no longer writes `peer_config`; ROLE answers `scope_exceeds_authority`; a peer-relative path
whose first segment is a peer id is qualified under the local namespace.

**Cut B — the application tier's ask of the core, and the identity/continuation rulings that came with it (go `-07-d`, arch
`-07-a` §2/§4 and `-07-b` §2/§3). Track T8 is B-7…B-10 and the chain check; T10 is B-3…B-6:**

- ⛔⛔ **SECURITY (denial of service). IDENTITY's chain check was 2^N in the chain's length** (§3.6 step 5, read
  literally): each link's verification walked and verified its own chain again, and a 32-attestation chain did not finish
  in 300 s. Anyone who may create attestations could build one from keys it holds. Each completed verdict is now kept for
  one top-level verification: 32 links verify in under half a second, 33 are refused.
- ⛔⛔ **SECURITY (escalation). A controller cap outlived the caller who configured it** (repair set §7.6): the §6.3 arrival
  mint re-minted from the persisted `controller_grants` as the peer's own act, after the caller's token was revoked.
  `peer_config` now records the caller's link (`minted_under`, `expires_at`), keeps the caller's chain, and a dead link
  mints nothing at configure or at any arrival. The controller cap carries no `parent` and no `minted_under`, and expires
  no later than the record.
- ⛔⛔ **SECURITY (escalation). `identity:create_quorum` copied a caller's `controller_grants` onto a fresh `peer_config`,
  bounded by nothing**, and the arrival mint read them. It now writes `trusts_quorum` only (§6.0). *Superseded by cut D
  (above): it writes no `peer_config` at all.*
- ⛔ **SECURITY (retention). A removed continuation's authority chain stayed held, and `keep`-able, for the peer's
  lifetime.** Only exhaustion released it. Now one hold runs continuously across the bind (E-14): the install's hold
  until the bind commits, then the bound continuation's reliance, ended by any removal or replacement. A failed
  re-install leaves the old chain held.
- **A configured foreign prefix now versions** (H-5 rule 1): it used to be accepted and never fire. **A tracked root is
  keyed by its absolute prefix** (`project/` → `system/tree/root/{self}/project`), and a tracking or revision config
  whose prefix lacks its trailing `/` is `400 invalid_params`.
- **Under `/`, the required excludes are the local namespace's** (H-6, ruling `SA-PY-120`): `system/*` covers nothing
  there and is refused, and `{local}/system/*` is accepted. Validator, version-root builder and dispatch read one subject.
- **A prefix is armed with its revision config, not before it exists.** A config set through `revision:config` used to
  run with no excludes at all; under `/` the peer then versioned its own writes and fed itself.
- **A revision config delete is addressed by `prefix`** (H-2): it used to fall back to `name`, and a missing `prefix` is
  now `400 config/invalid-prefix`. A `set` whose `prefix` param disagrees with its config is refused (V7).
- **A continuation's advance presents its stored capability at the target's path check**, not the trigger's (§3.6b).
- **A cross-peer dispatch carries `deliver_to` and a `deliver_token` granted to the servicing peer**, which delivers the
  result (§3.6 step 4, §3.6a). A wildcard `deliver_to` mints nothing.
- **A typed decode refuses an entity of another type** (B-5): `tree:merge` names a forwarded error rather than answering
  `404 snapshot_not_found`, and a blob's chunks must be chunks.

**A mint is judged in the frame its grant was written in, `keep` answers only what the caller could read, and a
continuation's stored authority is verified — T8, "cut A" (go `-06-b`, `-06-d`, `-07-a`):**

- ⛔⛔ **SECURITY (escalation). `capability:configure` and `handler:register` admitted a mint wider than the presented
  capability**, because both read both sides in the caller's granter's frame: a foreign leaf `data/*` (X's namespace)
  covered an entry of `data/*` that every later handshake re-mints in **this** peer's frame. `capability:request` and
  ROLE's RL2 had the other wrong reading — both sides local — which admitted the same mint and refused the legitimate
  `/{X}/data/sub/*`. Every mint at a caller's request now reads what it mints in this peer's frame and the presented
  capability in its granter's (core §5.5a surface 4, `POST-0.8.3.31-A` E1–E7), through one kernel helper,
  `entity_core.capability.delegation.mint_within_presented`, and a gate fails any handler-tier subset check that does
  not name its frames.
- ⛔⛔ **SECURITY (escalation). IDENTITY `configure` minted `controller_grants` with no comparison at all** (I-2): any
  holder of `identity:configure` named what the peer signed to a controller. It is now bounded by the presented
  capability — `403 scope_exceeds_authority`, no cap issued. §6.0a's `expires_at`/`parent` sentence is not built; see
  `SA-PY-119`.
- ⛔⛔ **SECURITY (escalation). A continuation's stored `dispatch_capability` was never verified** (CONTINUATION §3.6
  step 5, §4.2, §4.3): an installer holding only `install` and `advance` stored a root it signed itself, granting `/*/*`,
  and reached every handler. It is now verified at install and at every local advance — chain, signatures, local root,
  every link's validity, revocation — and the leaf must be granted to the host. A revoked capability, or one under an
  expired ancestor, no longer dispatches.
- ⛔ **SECURITY. The result `deliver_to` was unbounded** (CONTINUATION §3.6a): results went out under the trigger's
  `deliver_token`, or else the continuation handler's own grant, which reaches every inbox. Install now bounds
  `deliver_to` by the installer's capability (`403 scope_exceeds_authority`), and each result goes under a one-path token
  clamped to the dispatch window and never minted after it.
- ⛔ **SECURITY (oracle). A remote `system/signature:keep` answered *held* for any hash, to any caller**, because any key
  makes a genuine signature over any hash — and a kept signature was itself a held target, so one identity could keep
  without bound. A remote caller now names the path P, signs as itself, may not name a signature pointer, and gets an
  answer only if a `system/tree:get` of P would pass — the presented capability **and `system/tree`'s serve bound**,
  which an unreadable bound refuses. `keep` answers `404` only where `get P` already would (`POST-0.8.3.31-A` §2,
  DRAFT 2). The peer's own `keep` is unchanged.
- ⛔ **SECURITY (integrity). `system/content:ingest` stored any `{type, data}` under any `content_hash` the caller
  named**, in every mode, and `substitute`'s chain stored whatever a `:try` handler returned under the missed hash. Both
  now validate — `400 hash_mismatch` before anything is stored — and `ContentStore.put` refuses a carried hash that is
  not the entity's own.
- ⛔ **REVISION §6.1's required excludes were judged in the wrong frame**: a `/{local}/system/` prefix took `auto_version`
  with no excludes, and a `system/` prefix demanded root-framed excludes that the runtime never matched, so a validated
  config versioned every `system/history` and `system/clock` write. Every spelling is now judged in the prefix's own
  frame, and the runtime runs exactly the spelling the validator judged.
- **The attestation chain walk accepts 32 attestations, not 33, may not be raised above 32, and re-explores an
  attestation only at a smaller depth** (ATTESTATION §5.1/§9.1 as folded, `POST-0.8.3.31-A` X-10′). It was one step
  past the cohort, and its path-local visited set was exponential in depth.
- **Named as not built at cut A, and all three built in cut B (above):** CONTINUATION §3.6b; v1.30's *"any other removal
  or replacement"* ending for a continuation's retained chain; and `SA-PY-120` (a `/` revision prefix's excludes were
  read in two frames).

> The line this replaces cited the post-`0.8.3.29` DRAFT 3 amendment, the C DRAFT 11 / D DRAFT 4 lines and
> companion DRAFT 18 as drafts; all of them are now `0.8.3.31`'s folded text (arch `-06-a` §1).


> ⚠ **The repair set is cited separately from the companion on purpose.** DRAFT 16 closed the
> companion's scope, so these rulings are not companion items — they are a **held proposal's**
> §7, and §7 is new. The other 27 findings in it stay held. A `Protocol:` line that folded
> them into "DRAFT 18" would claim this build targets 27 things it does not.

> ⭐ **DRAFT 16 closes the companion's scope** (proposal §3): a finding that one of items 1–60
> is wrong *as written* reopens it, and anything else — including another pre-existing
> IDENTITY or QUORUM hole — goes to that extension's own revision. So this is the last entry
> in which a companion item number is a thing this build is catching up to.

> ⚠ **F200 is no longer named here, and that is a withdrawal rather than an omission.** Arch
> ruled F200's *"After admission"* reading **wrong** on 2026-11-03 and replaced it with core
> D DRAFT 3's full order — path check, admission, precondition, binding test. A changelog line
> citing a withdrawn ruling as a level this build targets is a false claim about the build.

> ⚠ This line read *"through revision `0.8.3.18`"* while `dev` had absorbed the line through
> `0.8.3.29` across eleven rounds. Corrected rather than carried: per [ADR-0002] the targeted
> spec level is the one thing this file has to state exactly, and a `Protocol:` line eleven
> revisions behind the build is the failure mode the out-of-band convention exists to prevent.

**A write is judged ONCE at a fixed point, `put` is an arrival too, and §9.2 confines only
what is not the handle — the signature companion's DRAFT 18 and the identity repair set's §7:**

- ⛔⛔ **SECURITY (silent refusal, and the order decided it). The arrival convergence judged
  one pass in bind order, so a correct statement that bound before the state its verdict reads
  was refused and unbound.** Repair set §7.2: *"phase 1 runs for them after the write's last
  binding, and the order in which the write binds them MUST NOT change any verdict **or any
  side effect**."* Item 42 had made what is *kept* order-independent; what is *judged* was not.
  A merge carrying a `quorum-publish` and a correct `identity-rotation-recovery` of its handle
  judged the recovery against an entry the same merge had not yet seeded — and reversing the
  two paths gave the opposite verdict for the same two statements. Measured from outside as
  `entity-core-go`'s `P-G-05f-1`.
  **The convergence is now a fixed point**: every candidate is re-judged until a whole pass of
  verdicts repeats, each statement's side effects run once on the pass it is first accepted on,
  and the fail-closed unbind happens at the fixed point rather than during it.

- ⛔ **And re-judging only what was refused would not have been enough** — arch's addition to
  the ruling (`ROUTING-2026-11-05-b` §3.1), reached by reading go's implementation rather than
  running it. Accepting a statement can change what another statement's verdict reads: item 54
  moves a contacts entry. Two recoveries in one merge both read the entry for `k1` and one of
  them moves it, so a loop that stops asking about an accepted statement keeps a verdict its
  own state no longer supports. The row drives both bind orders and asserts the refusal, the
  control, **and where the entry ends up**.

- ⛔ **SECURITY. A remote `system/tree:put` was not an arrival, so it was a bypass of the
  operation that is judged** (repair set §7.3 / R-5, this project's `SA-PY-114` residue).
  §6.3's convergence point is *"regardless of source"*; `merge` was built and `put` was not, so
  the same unverifiable cert was unbound when it arrived in a snapshot and **kept** when it
  arrived as a single write — and `enumerate_live_*` reads the index, not a verdict. The keeper
  and the convergence now share one call site (`_keep_and_converge`) and both operations reach
  it. A local write never does: identity's own operations emit under their own grant, a
  bootstrap emits as bootstrap, and an L0 write is this peer's operator, so item 52's *keep the
  binding* is untouched.

- ⛔ **A recovery of a cert that is not handle-bearing was refused, because a MUST on a field's
  VALUE was read as a MUST on its presence** (`SA-PY-117`, go's `P-G-05f-2`). Item 55 binds
  *`old_handle` MUST equal `target_cert.attested`*; §4.3's field table makes the field REQUIRED
  only *"for `identity-rotation-recovery` on handle-bearing certs; OPTIONAL for others."* So
  Q's recovery of its own **internal** controller cert answered `400
  attestation_not_verified` here and `200` at go and rust. ⚠ Its control — a controller cert
  created identically — passed, which exonerated the request shape and the keeper and sent the
  first trace to the quorum resolver. `old_handle` is now checked when present, required only
  for a handle-bearing target, and a recovery that names no handle answers to item 55's first
  bullet alone: the reader's own `trusts_quorum`, read unconditionally.

- ⛔ **§9.2 confines the controllers that are not the handle, and the old check ran in the one
  place it could not fire** (repair set §7.1). Read literally, §9.2 refuses the three-key
  default's own voice — there the controller **is** the public handle, so every public agent
  cert and every handoff of the handle carries its signature. `GUIDE-IDENTITY` §8.3 already
  said confinement is a four-key property and the repair set had filed the contradiction on
  2026-09-09; go found it building the rule and arch confirmed the reading. **At this seat the
  check was also in the wrong place and used the wrong evidence**: a pre-bind scan in
  `create_attestation` over *already-bound* signatures, so it was a no-op on a fresh create and
  never ran for an arrival at all — go's four-key arm measured an internal controller's public
  agent cert being kept. It is now a clause of `identity_verify_cert`, over the statement's
  **entitled signers**, with the set scoped to keys attested by a non-handle-bearing controller
  cert that verifies to the reader's own anchor. An **ended** controller stays in the set, so
  two readers either side of a retirement's arrival agree. Two rows in
  `test_identity_v32.py` asserted the withdrawn literal reading and are inverted, with the
  reason recorded in place.

- ⛔ **SECURITY (self-denial). A capability effect ran on first acceptance, so a bind order
  could make this peer revoke its own capability for a statement it then refused** — and this
  one is **`entity-core-rust`'s finding, read in a packet we were only `cc:` on** (rust
  `ROUTING-2026-11-05-d` §2, its `A-R38-1`). The fixed point above must run the effects a
  verdict *reads* during the iteration, or it cannot converge; a local peer→controller cap is
  read by **no** verdict, so issuing or revoking one on first acceptance lets the bind order
  decide whether it exists. ⚠ **The revoke direction has no compensating action** — nothing
  un-revokes a cap — which is item 52's own asymmetry one layer down. rust had not measured
  whether anyone has it; the row here is red against the shape we had shipped an hour earlier,
  losing a peer→controller cap in one bind order and keeping it in the other. Phase 2b now
  dispatches on a closed effect class (`READS` / `CAPS` / `ALL`), so an unknown class raises
  rather than silently skipping an effect.

- **Open, and a real cohort split:** whether an arrival's keeper runs on a `put`
  (`SA-PY-118`, rust's `A-R38-3`). R-5 makes a `put` an arrival; items 22/34 keep an arrival's
  entitled signatures; core C §2 item 3 says *"carrying persists nothing, without exception"*.
  **rust built *no*, we built *yes*, and both are measurable from outside.** Our argument is
  that C item 3 struck the *dispatcher's* auto-binding and names a `put` as the legitimate
  alternative to it, while the keeper's *who* is only the signers a statement's own type
  entitles. Built our way; routed with the divergence stated.

- **Confirmed, nothing to build:** a rotation's entitled signers are every key its own rules
  name, and `identity_entitled_signers` already answers all three sets — go measured its new
  by-sync row PASS here on all five arms, so arch's in-round keeper item (added from a read of
  our code, not a run of it) was already met. And an arriving **revocation** that cannot verify
  yet keeps its binding (repair set §7.4 / R-6), which this seat already did; go changes.

- **Open, following go:** whether §9.2 applies to a revocation at all (`SA-PY-116`). The two
  rules point opposite ways and refusing a revocation is fail-**open**. go built the exemption
  and asked arch; we build it identically so the cohort does not split while the question is
  open.

- ⚠ **A gate went red on a refactor it should not have cared about**, and the fix is in the
  gate. `test_the_merge_keeper_runs_with_no_suspension_point_before_it` was keyed to
  `keep_arriving_signatures(`'s call site inside `_handle_merge`; the call moved one level down
  into the body `put` now shares. The property was untouched. It now checks the caller's
  statement order **and** that the callee is a plain `def` containing no `await` — which is the
  property, covers both callers, and is stronger than the form it replaces.

**An arriving statement is judged, phase 2a is an arrival's rule, and a rotation's entitled
signers are every key its type names — the signature companion's DRAFT 17:**

- ⛔⛔ **SECURITY. Nothing judged an identity-context attestation that arrived by sync, so a
  quorum could take a handle it had never been given** (`SA-PY-114`). `EXTENSION-IDENTITY`
  §6.3 makes `process_attestation` the convergence point *"regardless of source — sync, local
  create, L0, `envelope.included`"*. **Two of those four sources were implemented.** An
  arriving cert, `quorum-publish` or lifecycle event bound at its path and was never verified,
  never unbound, and seeded nothing — so a contact's trust anchor was never set by a correct
  publish, and a recovery for a handle with no entry was **applied**. Measured from outside by
  `entity-core-go`'s five DRAFT 17 two-peer rows, four of them failing at the fixture step
  that seeds the entry and one as a fail-open. Now `converge_arriving_attestations` runs
  §6.3's phases over every statement a `system/tree:merge` binds — **after** the merge's
  keeper, because the keeper is what stores the carried signature the verifier reads, and over
  the whole bind set, so what is judged does not depend on the order one write bound in. It
  shares one body with the invoked operation, under IDENTITY's own frame rather than the merge
  caller's.

- ⛔ **SECURITY (silent denial). A correctly signed rotation verified nowhere, because the
  keeper did not keep the signatures its type names.** A `identity-rotation-handoff` is
  dual-signed and its `attesting` is a key, so `entitled_signers_for` kept k0's signature and
  dropped k1's, and a contacts entry never followed its handle (item 54). A
  `identity-rotation-recovery` is judged against the **cached publish's** set as well as the
  current one (§9.4, item 49), and only the current set was kept, so a recovery after a quorum
  update was refused at every contact. `identity_entitled_signers` now answers both, with the
  cached set read from the bound entry and only where that entry is the recovery's own
  quorum's. ⚠ Both were **silences**: a dropped signature ends with the request, and the
  reader that needs it cannot tell *not kept* from *not signed*.

- **An invoked `process_attestation` unbinds nothing** (item 59, this project's `SA-PY-112`,
  ruled option 1). §6.3 phase 2a's fail-closed unbind is scoped to *"a binding that a sync or
  other non-local path produces"*; a path a caller **names** is already bound, by an arrival
  that passed phase 1 or by a local create item 52 keeps. Unbinding on an invoked failure let
  **any** caller holding `process_attestation` delete an attestation kept bound for its
  signatures — a write the grant does not give, reached through an operation that reads. It
  was live at all three implementations.

- **A lifecycle event whose target is itself a rotation takes the tier of the cert its chain
  terminates at** (`SA-PY-115`). §5.3 reads `properties.mode` from the target and a rotation
  has none, so *a recovery of a handoff* resolved to no storage path and `create_attestation`
  answered `400`. The chain is followed to the cert, bounded; a chain ending in anything else
  resolves to nothing rather than to a default tier.

- **Rulings received, nothing to build:** phase 1 runs in full on a local create, step 5
  included, with no side effect until it passes (`SA-PY-108`); a recovery does **not** remove
  its target from §9.2's confinement set, which is this project's reading and is now item 57's
  text (`SA-PY-109`); item 54's seeding condition is evaluated when the publish arrives and
  the keep-time retry here is conformant (`SA-PY-110`); and a top-level internal controller
  cert is retirable at its own agents through `trusts_quorum` (`SA-PY-111`).

**The reader's own anchor decides, a handle names its own quorum, and a local create verifies
what it binds — the signature companion's DRAFT 15 and DRAFT 16 (items 49–60) in one round:**

- ⛔⛔ **SECURITY. Any quorum could retire or recover any identity's certificates, at the
  identity's own agents and not only at its contacts** (item 55). `identity_topology_for`
  judged a recovery or a retirement K-of-N over its **own** `attesting` quorum, and §3.6 step
  5 skips the chain walk because that party is a quorum — so **nothing tied `target_cert` to
  the acting quorum at all.** Quorum Q′ signed a retirement naming the victim's controller
  cert, it verified over Q′'s own set, inherited the target's function (§4.3), and the side
  effect **revoked this peer's local peer→controller capability for the victim's key.**
  Measured live at this seat from outside, by `entity-core-go`'s gate row
  `identity_d15_a_retirement_by_another_quorum_revokes_no_cap`. Now: a recovery, retirement or
  revocation is applied only where **this reader's own anchor** for the target's identity is
  the event's quorum — `trusts_quorum` for a handle this reader's quorum certified (item 58),
  and otherwise the cached contacts entry, **named from the target and never found by walking
  a chain**, because a chain can pass through handles whose entries name different quorums.
  `old_handle` must equal the target's `attested`, a handoff's `attesting` must too, a handoff
  of a recovered or retired target is refused, and an absent target is `404
  attestation_not_found`.

- ⛔⛔ **SECURITY. A quorum that certified the victim's key could revoke every certificate
  beneath it, by grinding a content hash** (item 56). `identity_is_authorized_revoker`
  accepted *"the quorum at the root of `target_cert`'s chain"* — and any quorum may certify
  any key, so Q′ certified the victim's controller key with a cert sorting below the genuine
  one, ATTESTATION §5.1's existential walk then ended every agent cert at Q′, and Q′'s
  revocations counted. **The chain walk is withdrawn**; a revocation of an `identity-cert`
  counts only from item 55's anchor. **Self-revocation is untouched** — applying the anchor
  test to it would refuse every controller's revocation of the agent certs it issued, which is
  a total and silent loss of ordinary revocation.

- ⛔⛔ **SECURITY. Any quorum could claim any handle and so seed that handle's trust anchor**
  (item 54, which **withdraws** DRAFT 14's item 46 condition this project shipped one round
  ago). A top-level `identity-cert` is K-of-N by its quorum and the key it certifies does not
  sign it, so DRAFT 14's *"the contact holds a live cert, verified as Q's, attesting h"*
  proved **Q's claim about h** and nothing about h. Now an empty entry is seeded only by a
  publish **h itself signed**, which is the whole ownership proof — and a publish's
  `published_handle` becomes an entitled signer so the keeper keeps it. ⭐ The withdrawn
  condition was also **too strong**: in the four-key shape the identifier cert is internal and
  no contact holds it, so a four-key identity could never seed an anchor at all.

- ⛔ **A recovered key kept everything it held** (item 57). A recovery carries `target_cert`
  and not `supersedes`, so by ATTESTATION §4.3 the recovered certificate stayed **live** —
  and the controller walk's lowest-hash tie-break then answered the **compromised key**
  whenever the target sorted first. §9.6 already promised that key's attestations stop being
  authoritative. Now an applied recovery's target is treated as a retired cert at every walk
  and enumeration, and everything descending from it loses its chain with it. The recovery
  keeps the function it inherits, read from the target's properties rather than its liveness.

- ⛔ **A retired controller certificate was still enumerated live, so `:configure` minted
  the capability `:process_attestation` had just revoked** (§5.1, and item 57's shape). §5.1
  has required since it landed that retiring a cert leave `enumerate_live_*`, and nothing here
  read a retirement when enumerating. A revocation the next ordinary operation undoes is not a
  revocation.

- ⛔ **A capability was revoked for a statement nobody had verified** (item 52, and
  `entity-core-go`'s `P-G-04c-2`). `create_attestation` applied its cap side effects
  unconditionally, under a comment reasoning that pre-validation was safe *"because consumers
  will trigger the corresponding revocations"* — which holds for **issuing** a cap and is false
  for **revoking** one, since no consumer un-revokes anything. Phase 1 now runs on a local
  create, as `EXTENSION-IDENTITY` §6.3 phase 2a has required all along, and no side effect
  runs for a statement this peer has not verified.

- **A statement that does not verify answers `400 attestation_not_verified`** (item 52), at
  `create_attestation`, `supersede_attestation`, `revoke_attestation` and
  `process_attestation`, §9.4's cached-anchor check and item 55's binding included — one code,
  with no reason distinguishing them. **The binding stays** on a local create's refusal; a
  cross-peer arrival is still unbound. This **reverses** last round's sweep of three spellings
  onto `403 capability_denied`, which was filed as `SA-PY-106` at the time rather than held out
  on, and which arch ruled this way.

- **`process_attestation`'s request is the attestation's stored path, and params carry
  nothing** (item 59). This handler required `params.attestation`; all three implementations
  had invented a different shape, and the cost was not cosmetic — go's gate row for item 55
  hit this peer's `400 invalid_request` and never reached the defect it was written to find,
  **which was live underneath.** An unbound path is `404 attestation_not_found`.

- ⛔ **A revoked `quorum-publish` could still seed a fresh contact** (item 50). A revoked
  publish verifies and is **not a head**; a publish superseded by a revoked one stays
  superseded; a later publish continuing the revoked one's predecessor is the head and not a
  fork. A contact's cached anchor its quorum has revoked is kept and **dead**: every recovery
  against it is refused, and only a linked successor or a head the handle has signed replaces
  it — while a retirement or revocation naming its quorum **is** applied there (item 59),
  because a removal grants nothing.

- **`publish_attestation` checks the path it leaves, and reads it from where the entity is
  bound** (item 51). `unbind(old_path)` is a write the caller's request decides as much as
  `bind(new_path)`, and neither path is one a caller names. `new_path` is checked before the
  attestation is looked up, so a caller with no authority over the target tier cannot learn
  whether a cert exists. And `old_path` came from `properties.mode` — which a move does not
  rewrite, so after one move it named a tier the cert had left, and a second move left the
  entity bound at two tiers at once.

- **Item 54's entry follows its handle** — and this was never built: the §6.3 dispatch table's
  `update_handle_cache_to` existed as a constant nothing called, so after a handoff or a
  recovery the contacts entry stayed keyed to the old handle and every later lifecycle event
  for the new one found no anchor. An entry moves only where the **new** key signed; without
  that, a quorum recovers a cert of its own onto a victim's key and seeds the victim's entry.

- **Item 60: *handle-bearing* is function and path** — `function=identifier`, or
  `function=controller` bound under `public/cert/`. Deciding by function alone made a four-key
  identity's internal-controller retirement name an entry no contact holds.

- **`404 quorum_not_found` is IDENTITY's own code now** (item 53), which retires the
  cross-extension borrow this project ledgered one round ago as `SA-PY-107` — the same
  question all three implementations asked.

- ⛔ **And item 49 was reported as built here when it was not.** §9.4's cached-anchor check sat
  in front of an early return, so it **replaced** the current-set K-of-N rather than being
  added to it — which is item 41's retired-set attack reachable through §9.4, and which had a
  row of its own asserting the withdrawn behaviour. Both checks now run.

**A publish is anchored or continues one that verifies, a cached anchor is its handle's, and a
derived path is checked in its owner's frame — the signature companion's DRAFT 14 (items 41,
44–48), core C DRAFT 11 and D DRAFT 4:**

- ⛔⛔ **SECURITY. Any quorum could seed the trust anchor for any handle a contact had not yet
  cached, and §9.4 then validated that quorum's compromise-recovery rotation of the handle**
  (item 46). `seed_contacts_cache` keyed its entry by the arriving publish's own
  `published_handle` and checked nothing else — not that the publishing quorum was the
  handle's, not that the publish was the chain's head, and not that an existing entry was only
  replaced along its own chain. So Mallory's quorum published with Alice's handle, a contact
  seeded Mallory's snapshot, and the anchor that exists to stop a takeover performed one. Now:
  a publish seeds `contacts/{hex(h)}` only where the contact holds a live `identity-cert`
  verified as that quorum's, attesting `h` as `controller` or `identifier`; an empty slot is
  seeded by the **head** of the publish chain and nothing else; and an entry moves only along
  a `supersedes` chain that runs back to it, every link verifying over its predecessor's
  snapshot as written. Agreement with the reader's current set never replaces an entry. ⚠ The
  §9.4 half **was** built here and fail-closed, and it compared no `attesting` — so it proved
  K-of-N over *some* cached snapshot. It now requires the anchor to be the recovery's own
  quorum's. Found by arch's independent review of item 41; no implementation reported it.
- ⛔⛔ **SECURITY. A retired set whose keys leaked could anchor the publish chain at any reader
  new to the quorum, by forging a first publish and then a successor of it** (item 41). DRAFT
  13 judged a superseding publish over its predecessor's snapshot **whether or not the
  predecessor verified**, so the reader rejected the forged parent (it is not the current set)
  and **accepted the child**. A publish now verifies only if it is **anchored** — its signers
  as a set and its threshold equal `current_signer_set` at the reader's `as_of`, *and K of that
  set sign it* — or **continuing**: it supersedes a publish that itself verifies and that the
  quorum has not revoked, and K of that predecessor's snapshot as written signs it. Clause 1
  requires the current set's **signatures** and not only its fields, because a retired set can
  name the current set perfectly while carrying its own `published_handle` and consumer keys,
  which is the payload a contact caches. **The head** is a verifying publish that no verifying
  publish supersedes, and **two heads are a fork that determines nothing** — on two *heads*,
  not on two differing sets, so heads naming the same set do not read as agreement. ⚠ **This
  is the one wire verdict that changes in this round**, and one DRAFT 13 row here asserted the
  rule it withdraws.
- ⛔ **IDENTITY bound every path it derives with the caller's authority never consulted — zero
  `check_caller_permission` call sites in the whole handler** (item 45, core §6.8 row 1,
  landed). An attestation's §5.3 tier path, a revocation's canonical path and
  `publish_attestation`'s new path each contain the hash of an entity the handler itself
  authors, so no caller can name them and dispatch never saw them. All three are now checked
  in IDENTITY's own frame under the operation the caller invoked. ⚠ **And a composed write is
  checked in the NAMESPACE OWNER's frame**: `create_quorum`'s quorum entity is authorized as
  **`system/quorum` `create`**, never as `system/identity` `create_quorum` — *"IDENTITY's
  surface is a route to QUORUM's authority, not a second grant of it."* `system/identity` gains
  a serve bound, which it had lacked on the reasoning that writing under the caller's authority
  needed none; that is the condition row 1 governs, not an exemption from it.
- **`:update` and `:publish` name the quorum, and the handler compares** (item 44). The single
  effective target is `system/quorum/{hex(params.quorum_id)}`; any other path is
  `400 invalid_request`. All three implementations required a target and compared none, so a
  handler could act on quorum Q while dispatch had authorized Q′ — a subject nobody checked.
  ⚠ The comparison refuses what this repo's own fixtures were sending: two test helpers
  existed only to reproduce the handler's `make_attestation` call byte for byte so a row could
  pre-compute the **event** path, and both are deleted rather than corrected.
- **QUORUM and IDENTITY get their error-code tables, and sixteen spellings leave `identity.py`**
  (item 47). QUORUM gains `404 quorum_not_found` and `400 quorum_resolver_unavailable`;
  **`:verify` now answers an unavailable resolver as a read** — `200 {valid: false, signed_by:
  [], reason: "quorum_resolver_unavailable"}` — where it refused with `400`, which was the one
  item-47 gap another implementation's gate measured here. IDENTITY's table adds no code and
  everything outside it falls back to its status's default. Two of the resulting codes are
  judgement calls and are routed rather than settled: `SA-PY-106` (a signature failure landing
  on the authorization default) and `SA-PY-107` (a 404 whose domain is QUORUM's).
- **No hook the bindings trigger reads between a merge's bind and its keep** (item 48, which
  ruled `SA-PY-105` *conforms* and then named the condition we had not stated). Our defence
  was the absence of a suspension point; arch's answer is that this is *"necessary but not
  sufficient — a hook that runs on a binding is a reader."* Checked and it holds:
  `process_attestation` is reachable only as an explicit operation, and subscription delivery
  is scheduled rather than run. ⚠ **But it holds by the registration set, not by
  construction** — eleven synchronous emit hooks run inside the bind loop, seven matching every
  URI — so each is now ledgered with the reason it is not a reader, and a new one fails a gate
  until someone writes one down.

**A publish names keys, a keeper selects from what the write binds, and a core retention ends
— the signature companion's DRAFT 13 (items 41–43), core C DRAFT 10 item 3c and D DRAFT 3:**

- ⛔ **A correctly signed `quorum-update` arriving by `tree:merge` bound, counted for nothing,
  and the quorum never rotated — there was no keeper on the sync path at all** (items 22, 34).
  A signature's only home is `/{signer_peer_id}/system/signature/{hex(target)}`, another
  peer's namespace, which the rule explicitly refuses to widen a sync surface into. A merge
  ingests its `source_envelope.included` into the content store and binds what its snapshot
  names, so a carried signature stayed content-store-only — and a reader consults this
  request's `included` and then the pointer, never the store. The next read carried nothing
  and found nothing. **`tree:merge` now keeps each synced statement's entitled signatures,
  after applying every binding**, so one write's bind order cannot change what is kept.
- ⛔ **A caller could choose whose signatures a keeper keeps, by carrying a predecessor it
  never bound** (item 42). Both the keeper and the verifier read a quorum's predecessor and
  its quorum entity from the **content store** — which is what a request *carries*, not what
  it binds. An entity a write carries and does not bind is under no authority at the peer, so
  selecting from it reached the every-namespace write the core rules out, through a field
  rather than through a path. Both now read bound state at the canonical path, and the
  keeper's and the verifier's answers are **one function** instead of two copies.
- ⛔ **Once a quorum had been updated, every correctly signed first `quorum-publish` was
  refused** (item 41). A statement with no `supersedes` was judged over the quorum **entity's**
  original set; that rule names *updates* only. A first publish is about none of the quorum's
  own events, so it is judged by the current signer set. It failed closed, which is why
  nothing saw it.
- **A `quorum-publish` names keys, and no reader resolves them again** (item 41). A publish's
  `signers` are the set the resolver returned at publication, so resolving them a second time
  empties every slot under a resolution mode and refuses a genuine signature. The judging set
  now carries whether its members are keys or references. **The recovery anchor needs no
  resolution mode, because it holds keys** — already true here, and now pinned by a row.
  A publish also leaves the signer-set walk entirely, which that walk's own `kind` filter
  already said: with publishes in it, *"a first publish is judged by the current set"* is
  circular and refuses every first publish.
- ⛔ **A quorum's own event verified differently through the generic verifier than through the
  walk** (item 43). The verifier judged every statement of a quorum party over the *current*
  signer set, including the quorum's own updates — which is the set such an event installs, so
  a quorum authorised its own replacement. It also meant the liveness filter could never fire
  inside a quorum chain, because the verifier re-entered the walk it was being asked about and
  fell back to a single-signature form against a party that holds no key. One chain, one
  answer, and no re-entrancy.
- ⛔ **Both of the core's own stored-authority retentions outlived the authority they served**
  (core C DRAFT 10 item 3c). `register` and `configure` retain the caller's capability chain
  so a later read can resolve what bounded the mint; `unregister` released its own, a policy
  entry's removal released nothing, and a plain removal of a grant's binding released nothing
  either — so every re-registration grew both what the peer holds and the set of signatures
  `keep` accepts over it. **A retention now ends when its authority is no longer bound**,
  however that happens, and the chain is kept *after* the write that establishes it.
- **A policy entry's canonicalization moves its retention instead of ending it.** Rewriting a
  Base58-keyed entry at its canonical hex path unbinds the old one — which, under an end
  condition read at request time, silently revoked the chain of an entry that is still there
  and still relies on it.
- **`put` checks the path, then admission, then the precondition, then the binding** (core
  D DRAFT 3). Unchanged here: this peer already checked in that order, and the row that pinned
  it as a declared position on an unruled question is now the rule's row.
- **`quorum:update` and `:publish` take the quorum's path as their resource target, derive the
  event path, and authorize the derived path against the caller's capability.** Comparing the
  target against the derived path refused every wire publish: that path contains the hash of
  the attestation the handler is about to author, so a caller can only name it by reproducing
  the handler's construction byte for byte. The target stays required. The quorum handler now
  declares a serve bound, because a handler whose bound is its empty own grant serves no
  caller-directed path at all.
- **`register` and `unregister` accept every spelling of their resource target.** Both tested a
  literal `system/handler/` prefix, which refuses the peer-qualified and `entity://` forms of
  the same path.
- **Every refusal the quorum handler answers at `400` carries that status's default code.**
  The handler's `400` slot held five spellings no specification defines; the one named
  normatively stays. The unit of conformance is the **slot**, so retiring a single synonym
  would not have satisfied it.

**A quorum's revocation of its own event is final, and a keeper that resolves nothing keeps
nothing — the signature companion's DRAFT 12 (items 32–40) and `tree:put`'s admission order:**

- ⛔ **A correctly signed `quorum:update` of an identity-resolved group silently never took
  effect** (item 34). The read path resolves a quorum's members through their controller
  certs and then looks for signatures **by the resolved controller keys**; the keeper that
  decides whose signatures a creating operation may retain returned the **member
  references** for exactly the two event kinds whose set is read from an event's own fields.
  So the signature ended with the request, the walk found none at read time, and the group
  did not rotate — **with a `200` on the wire and nothing refusing.** No conformance vector
  at any of the three implementations can see this: every passing identity-resolved check
  verifies an *ordinary* attestation, which resolves through the normal path, and under the
  `concrete` mode the resolver is the identity function so the two sets coincide.
- **A revocation by a quorum of its own event is final** (item 33). It counts by its own
  `not_before`/`expires_at` alone: no revocation of it and no successor of it counts, and no
  verifier runs for one. Reversing such a revocation would hand the quorum back to a set
  whose own members withdrew it — and the usual reason to withdraw is that the set's keys are
  no longer trusted. The set holding the quorum afterwards reaches any set it wants by
  signing a **successor**, which it is already entitled to do. *This peer already answered
  correctly, by accident: the reversing recursion opened on a guard that returns early for
  anything that is not a quorum event. It is now final by construction, and the test asserts
  that no set is resolved to judge such a statement rather than asserting the answer.*
- **One unverified controller certificate no longer refuses `configure` outright** (item 36).
  Phase 2 enumerates **verified** live controllers; a certificate that does not verify is
  ignored rather than fatal, and `403 controller_invalid` is **retired** along with phase 3
  — a check that re-asked phase 2's question and could only disagree by refusing something
  phase 2 had admitted. Junk in the tree is not a veto over a genuine controller.
- **A forked signer-set chain answers `409 quorum_chain_forked` on a write** (item 38),
  carrying the quorum id and the fork point, while `quorum:verify` answers a **read** —
  `200 {valid: false, signed_by: [], reason: "quorum_chain_forked"}`, with `reason` present
  only when no set is determined. This closes `SA-PY-101`: the spelling was in no code table,
  so emitting it as a status code was non-conformant under §3.3's default-code force, and
  this peer refused under an existing spelling and routed the ask instead of inventing one.
- **The chain is walked by branch** (item 32): a superseding event with a live descendant is
  passed through even when it is itself revoked, so a retired set cannot roll a quorum back,
  and any chain of three resolves to its head rather than to the quorum entity's original
  set. *Already the shape here; now the text says so.*
- **`tree:put` admits a submission before it tests any precondition** (arch's F200). A
  tampered entity submitted with a stale `expected_hash` now answers `400 hash_mismatch` —
  the submission was never admissible — rather than `409 hash_mismatch`, which told the
  caller it had lost a retryable race. Both refusals share one token and are different rows
  of the error table. The authorization check on the write path deliberately keeps its place
  *above* admission, pending a cohort ruling on whether admission precedes authorization.
- **A signer set is resolved once, and a cache is optional** (items 39 and 37) — both already
  held here; item 37 relaxes a *"MUST cache"* this peer satisfied by caching the unresolved
  pair.
- **An ambiguously claimed party is undecidable** (item 40) — conformant by construction: a
  party's statements are judged by its key, and this peer has no verifier-claims registry
  that could take that over.

**What counts as a statement, and what a quorum's chain says, under the post-`0.8.3.30`
signature companion DRAFTs 9, 10 and 11 (items 26–31):**

- **A `quorum-update` counts only if it verifies, and only if its predecessor is a link**
  (item 30, and the half a per-update check misses). The signer-set walk trusted every
  `quorum-update` bound under `system/quorum/{q}/event/`, on the strength of a *Trust model*
  paragraph asserting each had been validated on arrival — and nothing made that true, since
  `:create` and `:update` bind without verifying and sync never passes through an accept
  point. **An unsigned `quorum:update` naming a new signer took the quorum at once.** The
  walk now verifies forward from the quorum entity, so an update that does not verify is not
  a link and carries nothing above it: an unsigned U1 naming X followed by a U2 that X signs
  over U1's set no longer makes X the quorum in two writes.
- **A statement about a quorum's own event is judged by the set that event puts in effect**
  (item 29), read from the event's own fields — never from `current_signer_set`, whose answer
  depends on whether the statement being judged counts. So the set an update **installed** may
  revoke it, with predecessor revival restoring the set before it, and the set it **replaced**
  may not. Entitlement is a field comparison tested before any verifier runs.
- **A forked quorum chain determines no set** (item 31). Two verified live successors of one
  event answer `quorum_chain_forked`, and nothing verifies as the quorum at that `as_of`.
  `EXTENSION-ATTESTATION` §5.3's larger-`(not_before, content_hash)` default is not used for
  a quorum: both fields are chosen by whoever signs, so a retired set whose keys leaked could
  sign a later-dated successor and take the quorum back. Failing closed turns that into a
  denial. `system/quorum:verify` answers `200 valid: false` with
  `reason: quorum_chain_forked` — the wire form is not yet pinned upstream and is filed as
  `SA-PY-101`.
- **A member whose resolution fails voids its own slot** (item 29), and the rest of the set
  resolves. An error at the set gave one member a veto over every quorum it belongs to —
  including the `quorum-update` that would remove it, which is judged over a set containing
  it. The resolution bound now travels in context across the verifier, resolver and liveness
  hops, where a per-invocation counter reset on every hop.
- **A retention ends when its authority is no longer bound** (DRAFT 9 item 6), not only at
  its declaring operation — by a plain `tree:put` removal of the binding or by a replacement,
  while a rebinding that changes only state keeps it (DRAFT 10 item 6). Read together those
  are a present-tense condition, so a kind declares *does the authority bound here still rely
  on this?* rather than hooking each write path — which matters because `:uninstall` removes
  its binding without going through the change pathway at all.
- **The signer-set cache holds the unresolved pair** (item 27) and answers what a fresh walk
  would (item 30), so a member's controller rotation is visible with no write under
  `system/quorum/`, and an update signed after it was bound takes effect at the next call.

**Statements a check keeps only when they verify — *find the live X* is not *find X*:**

- **A liveness check never examines its subject's own signature**, by design: it answers
  whether anything supersedes or revokes the statement. Three readers here treated it as a
  validity check, and each was reachable with no key at all. An unsigned controller
  certificate made any key a member's controller in **every** identity-resolved group that
  member belongs to; two unsigned certificates got a connecting peer past
  `identity_required` onto a real connection capability; and an unsigned certificate in
  `system/identity:configure`'s controller enumeration minted a live peer→controller
  capability and re-bound a grantee whose access had been revoked. Every reader now verifies
  the statement it keeps, and a gate fails any new call site that does not.
- **A quorum's self-revocation counts.** A second, single-signature check ran after the
  K-of-N one — and a quorum has no key and is named as `signer` by no signature — so **no**
  quorum self-revocation ever counted, at any reader. `system/identity:configure` answered
  `403 controller_invalid`, the controller walk returned a revoked certificate, and role
  recognition admitted an agent under one.
- **`system/identity:configure` with no live controller answers `200`** with `caps: []` and
  the peer-config persisted (item 28), rather than `403 controller_invalid`.
- **An already-resolved signer set is never re-resolved.** Passing both the resolved set and
  the resolution mode's resolver resolved every member twice: invisible under `concrete`,
  whose resolver is the identity function, and fatal under `identity-resolved`, where it
  emptied every slot — so a **genuine** controller's statement was not valid as its group's.

**Measured:** `make test` `5853 passed, 81 skipped`, exit 0. Cohort gate
(`entity-core-go/scripts/validate-complete.sh python`, check set at its 2026-11-02 tip — the
commit is on the internal tracker, which does not publish, because a `dev` sha resolves to
nothing for a reader of `master` ([ADR-0012] Am. 1)): **nine of eleven passes ran and every one
exited 0** — every surface `1838 · 1822 P · 15 W · 0 F · 1 S`, the core profile
`936 · 811 P · 11 W · 0 F · 114 profile-keyed S`, the unprotected binding
`1832 · 1815 P · 16 W · 0 F · 1 S`, multi-peer `215 · 213 P · 1 W · 0 F · 1 S`, role gating
`5 · 5 P`. The two that did not run are a flag only the reference implementation carries and the
protected binding this peer conformantly does not register.

> ⚠ One container run of the suite reported a single failure in a row that is deterministic by
> construction (its clock is injected) and that passes in isolation and on two further full
> runs. Recorded as **seen once and not reproduced**, not as a defect — the same standard this
> release applies to another implementation's report about this one.

**Which candidate a check accepts, and which one it keeps, under post-`0.8.3.29` DRAFT 3:**

- **§4.7's candidate is the identity entity, not any `system/peer` that verifies** (F170). The
  initiator's check of the responder's first frame accepted any included `system/peer` that
  derived the claimed peer-id, carried a verifiable `key_type` and was the key the proof's
  signature verified against — so a decoy carrying the responder's own key plus one extra data
  member satisfied all of it, on the **honest** signature, and was recorded as the connection's
  responder identity. The candidate's content hash must be the floor hash of exactly
  `{public_key, key_type}` (§4.5a item 1a), and at most one candidate per key can satisfy that.
  **The clause was missing because the previous round's fix put it there:** replacing a
  first-match selection with *"any candidate that satisfies the conjunction"* (F160) carried the
  old clauses forward, and the set quantified over was *the type* where the specification's set
  is *the identity entity*.
- **A capability a frame's root names is resolved, not searched for** (F160's third spelling).
  The reciprocal reentry-grant acceptance took *the one* `system/capability/token` in `included`
  and refused a second, so one appended entity — itself a well-formed grant by the same granter
  to someone else — ended an honest grant. The cap now resolves by the hash the root's `params`
  names, confirmed by recomputation, and a root that names none is refused rather than falling
  back to a search.
- **An unreachable hop is unreachable, never the authorization gate's `403`** (C-4). PD-2's
  presented credential is minted by the target on connect, so a connect that fails ends before
  the gate: there is no verdict to report, and reporting the unrelaxed denial reports a check
  that never ran. *Unreachable* means **no route** — including §6.11 (b)'s inbound connection,
  over which this peer originates by reentry — and a hop reachable that way answers the gate's
  denial, not a transport code.
- **A slot's verified occupant must be verified at THAT slot.** The never-displaced rule asked
  only whether the incumbent verified, and a signature at another peer's slot verifies — so an
  occupant that belongs to no slot here was protected, locking the genuine signer out of its own
  slot permanently. The incumbent's own `signer` must derive the slot's peer.

**The signature slot, the relay hop and the binding an address names, under post-`0.8.3.29`
DRAFT 2 and `EXTENSION-RELAY` 1.8:**

- **A write at a signature slot that cannot bind there is `400 signature_path_conflict`**
  (D-17). Every refusal in that path answered `403 permission_denied`, or `400
  invalid_request` where a field was missing. Neither is the fact: §3.3 reserves
  `permission_denied` for the executing handler's own grant, and nothing about the grant
  fails — the caller's bytes and the slot disagree, which depends only on the request and on
  what the slot holds. D-17 gives the code its defining home and one answer for the whole
  class: a different signer or target, a signature that does not verify, an entity that is
  not a `system/signature`, or a slot already holding a different verifying signature.
- **A dialer speaks the binding its address names** (§4.0a / §3.13). The profile-dial loop
  built its candidates from `(profile_id, transport_type, url)` and dropped every other field
  of the profile entity, so `system/transport.channel` never reached the dial and a profile
  published as `plain` was dialed over `ecs`. **Nothing was mis-negotiated, because there is
  no negotiation** — §4.0a: *"No bytes are exchanged to choose a binding"* — which is exactly
  why a dropped field is fatal rather than degrading: the binding is settled before the first
  byte, so a dialer that ignores `channel` has no later step at which to find out. An absent
  `channel` resolves to `ecs` where the profile is read, and `register_remote` can now write
  one.
- **A relay's next hop refusing the hop is the caller's `403`, not `200 forwarded`.** The
  refusal arm for this existed and sat **below** a predicate that asked *"did the next hop
  answer?"* — and a refusal the hop answers carries a body, so the one input `EXTENSION-RELAY`
  1.8 §3.1.1 names was the one input that could not reach the arm written for it. Only
  `401`/`403` come back: what the hop met further down is not ruled to flow hop by hop.
- **The outbound gate runs on the grant the target delivered** (§6.9a.2, DRAFT 2 §5). §1.4
  PD-2's *"presented credential"* is the `authenticate` response's grant — minted by the
  target, naming the connecting peer — and this peer ran the gate **before** the connection
  existed, so the only credential it could see was one a caller thought to pass in. Nothing
  does on the ordinary path, which left Dimension 4 decided entirely by the executing
  handler's own `peers` scope: **a handler whose function is dispatch at a peer it is handed
  could not work with a narrow grant at all.** A credential is now fetched when Dimension 4 is
  the whole obstacle, and only then — a denial on handlers, operations or resources cannot be
  cured by one, so refusing it needs no dial.

**Paths, admission and signature checks, under the post-`0.8.3.29` amendment:**

- **§1.4's path rules have one site** (`path_rules_hold`, D-16/F163). Control characters —
  U+0000–U+001F and U+007F — and empty segments are refused by a single predicate, called
  first by `validate_absolute_path` and at §6.5 resource admission. **C1 (U+0080–U+009F) and
  SPACE are admitted**, and that boundary is asserted rather than incidental. The control-
  character refusal already existed at storage; what moves is that admission makes it, **ahead
  of scope**, so one input gets one answer at every scope.
- **A `resource` entry is admitted on its normalized form** (D-15): `entity://{peer}/x` is
  admitted and answers exactly as `/{peer}/x` under the same grant, because the scheme's `//`
  is not an empty segment. `entity://{peer}//x` and `entity:///x` stay `400 invalid_path`.
- **Every check that a named signer signed a target accepts any verifying candidate** (F160).
  Two sites still selected one candidate and judged it: §4.7's initiator check of the
  responder's first frame took the first `system/peer` in `included`, and the reciprocal-grant
  acceptance walk took the first matching signature and failed on it. Either let anyone able to
  add to `included` deny an honest handshake or grant — deterministically, since `included` is
  in the received map's order. The verified identity is now returned to its one caller rather
  than re-selected downstream.
- **§4.2a is enforced on both sides over a binding that is not secure.** The binding a
  connection runs over had two homes and the security predicate read the one nothing wrote, so
  every TCP connection read as `ecs`: an own-session request over `plain` executed with no
  `expires_at`. The duplicate field is deleted, and `Connection.execute` now authors the
  deadline §4.2a requires of an unprotected request — it authored none on any binding, which
  the receive-side defect had made free.

**Relay forwarding, and the authority a second hop needs:**

- **An intermediate relay hop is authorized, and a refused one is no longer reported as a
  queued delivery.** `system/relay` declared an empty own grant on a reason true of only one
  of its two hops: the terminal hop re-enters the destination's own entrypoint and authors
  nothing, but the **intermediate** hop (`EXTENSION-RELAY` §3.1.1) authors a new
  `forward-request` naming the next relay, so §1.4 PD-2 reads that grant as the authority for
  it. With none, **every** table-resolved and source-routed hop was refused `403` before the
  dial. The handler then could not tell that refusal from an unreachable next hop — both are
  bodyless and the denial carried no code — so §6.2.1's fallback swallowed it and the peer
  answered `200 queued-fallback` for a hop it was never authorized to make. The denial now
  carries `capability_denied`, the fallback is conditioned on the transport's own
  `502 bad_gateway`, a refused hop answers RELAY §5.2's `403 capability_denied`, and any other
  dispatch failure answers `500 internal_error`.
- **A signature `put` naming a slot that is not its signer's is refused** rather than bound
  elsewhere and reported as success (§3.5/§4658). The slot was already derived from the
  signature's resolved signer, so nothing was ever mis-bound; what changed is that a write
  naming another peer's slot no longer answers `200` for a path that stays empty.

**Measured:** `make test` `5714 passed, 78 skipped`, exit 0. Cohort gate
(`entity-core-go/scripts/validate-complete.sh python`, check set at its 2026-10-19 tip — the
commit is on the internal tracker, which does not publish, because a `dev` sha resolves to
nothing for a reader of `master` ([ADR-0012] Am. 1)): pass 1
`1797 · 1781 P · 15 W · 0 F · 1 S`, pass 6 (`plain`) `1791 · 1775 P · 15 W · 0 F · 1 S`,
pass 7 (multi-peer) **`201 · 196 P · 1 W · 0 F · 4 S`** — zero failures, where the previous
round carried six. **Eight of ten passes ran and exited 0**; pass 7 still exits non-zero on
three skips that need a cohort started without open access, a posture the harness does not
arm. Passes 5 and 8 do not run against this peer.

**The 0.8.3 line is absorbed.** Unreleased and already breaking on the wire: the connect
refusal order changes which `(status, code)` a refused handshake answers, and two 403 codes
change which failure a caller is told about.

- **Connect refusals follow §4.7's total order** (`0.8.3.5`/`.10`/`.14`/`.16`). The key-type
  gate moves below `protocols` and `hash_formats`; §4.6's proof-of-possession steps emit the
  lowest-numbered failing step's code; an unimplemented connect operation answers
  **`501 unsupported_operation`** rather than `400 invalid_request`; an absent `nonce` field
  and an undecodable `peer_id` are structure (`400 invalid_request`) rather than
  authentication failures; a `peer_id` whose `hash_type` is unallocated answers
  `400 unsupported_key_type`; both legs of `hello` are authored at the ECFv1-SHA-256 floor;
  and an admitted `authenticate` consumes the connection's nonce whether it is accepted or
  refused.
- **The executing handler's own missing or invalid grant answers `403 permission_denied`**,
  not `capability_denied` (`0.8.3.6`/`.13`). The two codes split on whether a coverage check
  ran at all. A resolved handler with no runnable body answers `501 unsupported_operation`.
- **Compute install refusals answer `403 capability_denied`** (`EXTENSION-COMPUTE` 3.34), and
  a handler grant with an **empty** `grants` array is accepted as the valid pure-functional
  grant §6.8 defines (§6.2 item 1 / `0.8.1` CAP-1).
- **Reserved content-hash format codes are never minted or dispatched on** (`0.8.3.8`/`.12`).
- **The keepalive runs on accepted connections as well as dialed ones**
  (`EXTENSION-NETWORK` 1.12), and a dialed `Connection` now answers an inbound
  `connect:ping`. Without the latter, a conformant counterpart running 1.12 tears down an
  idle connection this client dialed.
- **`max_scope` is a ceiling, not the handler's grant** (`0.8.3.2`/`.3`), exposed as
  `ctx.serve_bound`. `PeerBuilder.with_handler` gains `internal_scope` for the handler's own
  signed grant.
- **An envelope's own signature is no longer ingested** (`0.8.3.18`) — it was one permanent
  tree binding per request, which §4.10(b) forbids.
- **A null or undecodable authority denies** instead of raising from inside an authorization
  check (`0.8.3.17`).

Development lands on `dev`; `master` carries the last release.

## [0.10.0] — 2026-09-20

_Protocol: Entity Core Protocol 0.8.2 (wire identifier `entity-core/1.0`, V7 §8.4)._

A minor bump, and it **is breaking**: this release changes which peers can complete a
handshake with this one, and which requests an existing capability authorizes. Nothing was
removed, renamed or re-signatured in the Python API of the four packages, and the CLI's verbs
and flags are unchanged — the breakage is entirely on the wire and in authorization.

*Breaking* is measured here against what a peer on the other end of a socket observes (the
advertised protocol identifier, the handshake sequence, and the `(status, code)` pairs a
refusal carries), what a minted capability grants, and the public Python API of `entity-core`,
`entity-handlers`, `entity-sdk` and `entity-cli`. Internal module layout, docstrings and
console rendering are outside it.

### Changed in ways that can break an existing caller

- **The advertised protocol version is `entity-core/1.0`, per V7 §8.4 — and the `protocols`
  intersection is now enforced (§4.5 / §4.7 row 1). Together these change who can connect.**
  This peer had advertised `entity-core/7.0` since the Genesis release: the specification's
  *title* version rather than the wire identifier §8.4 pins. It survived because §4.5's
  *"Intersection, must be non-empty"* had no implementer in any implementation — every peer
  carried the field on every hello and none read it, so a dead field could not diverge
  observably. A hello whose non-empty `protocols` set is disjoint from ours is now refused
  `400 incompatible_protocol` rather than completing a handshake with a peer that speaks no
  version we support. **A 0.9.0 peer of ours, which advertises `entity-core/7.0`, is
  therefore refused by a 0.10.0 peer of ours.** An omitted or empty list stays unconstrained
  (SA-PY-31). The identifier is a single constant, with a test pinning it to §8.4 and a gate
  against a second literal.
  *Earlier entries in this file describe the protocol as `entity-core/7.0`; they are left
  as written, because they record what was shipped.*
- **Requests an existing grant did not actually authorize are now refused.** Five enforcement
  points that the `resources` dimension was supposed to bind, and did not — a caller upgrading
  should re-read what its capabilities say before assuming the same calls still succeed:
  - Eight of `EXTENSION-REVISION`'s nineteen handler operations — `log`, `status`, `diff`,
    `fetch`, `fetch-entities`, `branch`, `tag`, `push` — called no permission check at all,
    and took their prefix from the caller's own params rather than from `resource.targets[0]`.
    Four of them write.
  - §6.3's per-entry listing filter was absent on all three bulk readers, so a grant's
    `resources.exclude` carved nothing out of a listing, an `extract` or a `snapshot`. With
    `limit` set, pagination ran over the *unfiltered* set, which is worse than a no-op.
  - `check_resource_scope` and `check_path_permission` each had a concrete arm and no pattern
    arm, so re-spelling a target as a pattern stepped past an exclude — including, through
    `EXTENSION-SUBSCRIPTION` §2.3, subscribing with `include_payload` to a path the grant
    excludes, which pushes the body on every write for the life of the subscription.
  - An unmatchable `exclude` carved out nothing instead of everything. It now excludes
    everything at evaluation, and a capability carrying one is invalid at mint, at delegate
    and at chain verification (`400 invalid_path`).
  - `resource.targets` narrowed to the empty set is no longer indistinguishable from an
    absent `resource` (§3.3). A continuation whose stored resource was self-excluded used to
    advance as though it had named none — at `tree:snapshot`, the whole tree — and a
    cross-peer dispatch dropped the field where the in-process one refused. The same request
    now gets the same answer through either door.
- **An id-scope dimension is no longer canonicalized as a path, which widens some grants.**
  `operations: {include: ["*"], exclude: ["*/apply"]}` authorized *no* operation at all: the
  §5.4 path sentinel was applied to `operations`, `peers` and `type_scope`, denying the whole
  dimension on a property unrelated to what it excludes. Those grants now authorize what they
  say. Also withdrawn: the refusal of a contradicting `scope.type`, which obliged reading the
  field whose absence is the safety property.
- **An unallocated `key_type` is refused at `hello`**, which §4.5 names as the canonical
  earliest reject point. The peer previously refused only at `authenticate`, so a caller that
  read the refusal off the second step now sees it on the first.
- **V7 §4.7 row 10 is split into its two failures, in both connection states.** A second
  `hello` mid-handshake is a state conflict — `409 connection_sequence_error`, consistent
  with row 9's `connection_already_established`. An
  unknown connect operation is `400 invalid_request`: nothing is out of *order* when the
  operation name exists in no state. Applied to the operations this peer actually implements:
  a pre-handshake `ping` (§5.1 keepalive, which this peer serves) was `400 invalid_request`
  and is now `409 connection_sequence_error`; an unknown operation on an **established**
  connection was `409 connection_already_established` and is now `400 invalid_request`. Both
  boundaries classify from one set.
- **Pre-admission framing refusals carry the cause's own code (§4.11).** An oversize frame is
  `413 payload_too_large` where one `else` had given every framing error `400 invalid_request`
  — `payload_too_large` had zero occurrences in the tree. A truncated frame now gets a coded
  refusal instead of a bare close logged as a clean hangup. A payload that decodes to
  something other than a map is refused rather than raising out of the framing layer. Whether
  the stream survives the refusal is now a property of the cause rather than a blanket close.

### Fixed

- **A handshake refusal at the `hello` step now carries the remote's `(status, code)`.**
  Both the TCP and HTTP dialers read `peer_id`/`nonce` straight out of the hello response
  and reported *"Missing peer_id or nonce"* for what was actually a coded refusal, dropping
  the remote's answer. Four §4.7 rows refuse at hello, so this affected all of them. The
  `authenticate` step already did this correctly.

## [0.9.0] — 2026-08-23

_Protocol: Entity Core Protocol 0.8.2 (`entity-core/7.0`)._

The first release since `v0.8.0` (2026-06-21) — 180 commits. Still a **research
preview**: built clean-room from the specification, with no shared code with the Rust
and Go implementations, so its job is to prove the spec is complete enough to build a
compatible peer from scratch and to serve as an interop peer for the other two.

The minor bump is SemVer for **added surface**: the workspace gained a fourth package.

### Added

- **`entity-sdk` — a new package, the L1 operations surface.** `EntityClient`
  (get / put / put_cas / list / remove / has / watch / unwatch / `execute`), the §12
  error hierarchy, path resolution, change events, the Level-0 `store` surface, and the
  L3 extension wrappers (`subscription`, `query`, `registry`, `revision`, `handlers`).
  The §16.1 MUST list closes. Tier 2 by declaration as well as by convention — it depends
  on `entity-core` alone and reaches handlers by dispatching to pattern strings rather
  than importing them, so the tier boundary holds by construction.
- **Registry** — REGISTRY v1.19: §4.1b's classifier, §4.3's pin-delta and
  set/get-resolver-config, §6a.9.2/§6a.9.3 (pending-binding, the by-request pointer,
  deny), and peer-issued registration.
- **Compute** — the v3.24 collection primitives, v3.25's four corners, v3.26's
  contained-error form, the C-8 closure-result positions, and §7.1's recursive walk
  shared by both walkers.
- **Signaling** — §4.5.1 `reflection_endpoints`, published verbatim and absent when empty.
- **Revision / auto-version** — §5.3's handler sentinel (rejected at write, honoured at
  merge), and §2.4 excludes reaching the trie on both paths that emit a version.
- **`entity-core start --max-lifetime`** (defaulted from `$ENTITY_PEER_MAX_LIFETIME`) — a
  debug peer reaps itself.

### Fixed

- **Two capability fail-opens** — CAP-6a ingest and the §5.2 `peers` dimension on the
  dispatch path that never ran it.
- **The `system/*` handler reservation was never enforced** — registering at
  `system/tree` returned 200.
- **SIGTERM is honoured.** As PID 1 under `ENTRYPOINT ["entity-core"]` the kernel
  discards an unhandled SIGTERM, so the peer was discarding every stop request and
  `podman stop` paid its full timeout and SIGKILLed, every time. A `serve_forever()`
  crash is now re-raised rather than parked by `asyncio.wait` and silently exited 0.
- **The interop suite hung rather than failed** whenever a foreign container held the
  port — five hand-rolled socket probes replaced by one shared liveness probe that asks
  for a handshake and a remote peer id, bounded by a timeout.
- Numerous spec-conformance corrections across registry, revision, type, authz,
  discovery, substitute, inbox, continuation, history and liveness — each pinned to the
  spec row it answers. See the commit log.

### Changed

- `entity_core.__version__` is now read from installed package metadata instead of being
  a second hand-maintained literal. It had drifted to `0.1.0` while `pyproject.toml` said
  `0.8.0`, and nothing caught it because nothing consumed it. There is now one source of
  truth for the version, and it is `pyproject.toml`.
- `docs/status/STATUS.md` moved to `docs/STATUS.md` ([ADR-0031]); the published rolling
  log is unchanged apart from its path.

## [0.8.0] — 2026-06-21

_Protocol: Entity Core Protocol 0.8.0 (`entity-core/7.0`)._

- Initial public research-preview release. Tagged `v0.8.0` at `ecf0ee4`.
