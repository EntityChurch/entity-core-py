"""What each built-in declares, now that there is no default self-grant.

> **S-15, revision 14:** *"Every handler, the peer's built-ins included,
> receives exactly the scope it declares; a handler that declares none is the
> landed pure-functional handler, and its serve bound admits nothing."*

.. rubric:: Why this file exists, and why it is a table rather than 24 edits

Until revision 14 every handler this peer registered that declared nothing got
§6.2's **default self-grant** — `handlers: ["*"]`, `operations: ["*"]`,
`resources: ["/*/*"]`, with `peers` omitted so §5.2 Dimension 4 still bound it
to the local peer. Revision 14 deletes the paragraph and its three rationale
paragraphs: *"a grant no one asked for is fail-open."*

⛔ **The default was doing three jobs nobody had written down**, and deleting
it without naming them is how a peer goes from fail-open to broken. go deleted
it, its unit suite stayed green, and **56 gate checks went red** across
`history`, `query`, `compute` and one `convergence` row. The three readers, in
this tree:

1. **Sub-dispatch authority** — `ctx.execute(...)` passes
   `ctx.handler_grant` as the authority for a dispatch the handler makes, and
   `ctx.execute_with_capability(...)` falls back to it. A handler that
   sub-dispatches needs to *declare* what it may reach.
2. **The serve bound** — `ctx.serve_bound` is *"the manifest's `max_scope`
   when declared, and the handler's own grant when it is not"*, and it is
   §6.8 row 1's ceiling on **how far a caller may direct this handler**. This
   is the one that took down `history`, `query` and `compute` at go: those
   handlers serve caller-directed paths and their bound **was** the default.
   A handler that serves a caller-directed path declares `max_scope`.
3. **One handler presenting another's grant** — `ctx.deliver_async` hands
   `ctx.handler_grant` to the delivery target. At go this was the inbox's
   grant being presented by subscription delivery, and *"that only worked
   because the inbox held the default."*

⭐ **A serve bound is not an authority.** It is only ever **intersected** with
a principal's capability (§6.3), carries no granter, no grantee and no
signature, and confers nothing. So `max_scope` here is wide wherever the
handler's job is *"serve whatever path the caller is authorized for"* — the
caller's own capability is what actually bounds it. `internal_scope` is the
opposite: it is **signed**, and it is the sole authority for a row-2 access,
so it is narrow and specific everywhere.

⚠ **An empty grant must fail CLOSED at every reader.** go's own serve-bound
check read a *nil* bound as *"none populated"* and applied no ceiling, so a
handler declaring nothing would have served everything its caller's token
allowed — the exact opposite of revision 14 §5. **At this seat it fails
closed**: `check_path_permission` returns `False` for a non-dict authority,
for `{}`, and for `{"grants": []}` alike, so absent and empty are the same
answer. `tests/unit/test_s15_no_default_self_grant.py` pins that.
"""

from __future__ import annotations

from entity_core.capability.grant import Grant

__all__ = [
    "BUILTIN_SCOPE_REASONS",
    "declared_scopes_for",
]


def _g(
    handlers: list[str],
    operations: list[str],
    resources: list[str],
) -> Grant:
    """One grant entry, with ``peers`` **omitted**.

    ⚠ **`Grant.create`, not `Grant.from_dict`, and the difference is
    `peers`.** §5.2 Dimension 4 defaults an *absent* `peers` to
    `{include: [local_peer_id]}` **and still checks it** — that is where the
    whole network bound lives, and it is why the old default self-grant
    omitted the field. `peers: ["*"]` is what the spec calls *"specifically
    wrong … the one direction that must not be widened"*. Building these
    entries any way that materializes a `peers` scope changes the dimension
    the grant is checked on.
    """
    return Grant.create(
        handlers=handlers,
        operations=operations,
        resources=resources,
    )


def _g_at_any_peer(
    handlers: list[str],
    operations: list[str],
    resources: list[str],
) -> Grant:
    """One grant entry **carrying `peers: ["*"]`** — a declared cross-peer reach.

    ⚠ **Read `_g`'s warning first: omitting `peers` is the default and is
    what bounds every other entry in this file to the local peer.** This
    constructor is its deliberate opposite, and two handlers call it:
    `system/relay`, once per hop it authors, and `system/revision`, for the
    `fetch` a `pull` sends to the remote its caller names (FOLLOWING §17.1).

    §3.6 names `peers: ["*"]` as the spelling for *"full cross-peer
    coverage"*, and §5.2 Dimension 4's own note says what the absent-field
    default is there to stop: *"an unscoped grant authorizing an outbound
    sub-dispatch at a peer it was never scoped to."* **The operative word is
    unscoped.** S-15's rule is that a handler receives exactly the scope it
    *declares*; a handler whose function is to dispatch at a peer it is
    handed has to declare that, and the declaration is signed and readable.

    The bound on such a grant is therefore Dimensions 1-2, which stay
    narrow: one handler pattern, one operation. It is **not** a licence to
    reach anything else at those peers.
    """
    return Grant.create(
        handlers=handlers,
        operations=operations,
        resources=resources,
        peers=["*"],
    )


#: Everything a caller may be authorized to reach. Used as a **serve bound**
#: only — never as an own grant — for the handlers whose job is to serve a
#: path the caller names. The caller's own capability is the real bound; this
#: says *"this handler does not narrow it further"*.
def _serves_any_caller_path() -> list[Grant]:
    return [_g(["*"], ["*"], ["/*/*"])]


#: ``pattern -> (max_scope, internal_scope, reason)``.
#:
#: ``max_scope`` is the serve bound (unsigned, intersected with the caller's
#: capability). ``internal_scope`` is the handler's **own signed grant**, and
#: an empty list means *"this handler needs no authority of its own"* — which
#: is the right answer for every handler that neither sub-dispatches nor acts
#: on its own behalf.
_DECLARATIONS: dict[str, tuple[list[Grant] | None, list[Grant] | None, str]] = {}


def _declare(
    pattern: str,
    *,
    serves: bool = False,
    bound: list[Grant] | None = None,
    own: list[Grant] | None = None,
    reason: str,
) -> None:
    """``bound`` is a serve bound the handler's text names exactly; ``serves``
    is the wide one, for a handler whose text names none."""
    _DECLARATIONS[pattern] = (
        bound if bound is not None else (_serves_any_caller_path() if serves else None),
        own,
        reason,
    )


def subscription_serve_bound() -> list[Grant]:
    """`EXTENSION-SUBSCRIPTION` §996's declared `max_scope`, verbatim.

    It bounds both reads the handler serves its subscriber: the
    `include_payload` body and what a notification discloses (A-67 §14.1:
    two levels, `hashes` with `get` or `event`). A-67 §14.1 removes the
    `list` entry a seat had added for a `paths` level no capability can reach.
    """
    return [_g(["system/tree"], ["get"], ["/*/*"])]


# --- the handlers that serve a caller-directed path -------------------------
#
# Each of these takes a path (or a type, or a query) from its caller and acts
# on it **in service of that caller's request**, so §6.8 row 1 intersects the
# caller's capability with this handler's serve bound. Their own grant stays
# empty: the authority for the access is the caller's, and keystone's trap is
# exactly this — *"the tree needs a serve bound, not authority."*

_declare(
    "system/tree", serves=True,
    # The bare path too: `/`'s root binds at `system/tree/root` itself, and a
    # pattern's trailing `*` takes a segment (go `-11-h`).
    own=[_g(["system/tree"], ["put"], ["system/tree/root", "system/tree/root/*"])],
    reason="keystone's trap: the tree serves caller-named paths, so it needs "
           "a serve bound and NO authority for them. Its own grant being "
           "the default was why row 1's ceiling was satisfied vacuously at "
           "every reachable site. **Its own grant is the root tracker's** "
           "(binding-admits §23.6, arch -11-o §1.1): TREE §3.4's structural "
           "summary consumer is a hook on every write, so it is TREE's code "
           "(core -C Am. 8), and it binds `system/tree/root/{P}` and nothing "
           "else. Rust was there first; go and py moved.",
)
_declare(
    "system/*", serves=True, own=[],
    reason="peer introspection over caller-named system paths; it makes no "
           "sub-dispatch, so it needs no authority of its own.",
)
_declare(
    "*", serves=True,
    own=[_g(["system/tree"], ["get", "put"], ["/*/*"])],
    reason="⭐ **The fallback storage handler delegates EVERY operation to "
           "`system/tree` through `ctx.execute`** — read/get, write/put, "
           "list and delete — so its own grant is read as the authority for "
           "that sub-dispatch. go has no handler of this shape, so no routed "
           "list could have named it: it came out of this seat's own census "
           "of `ctx.execute` call sites, and the symptom was `403 "
           "\"Capability doesn't allow put on handler system/tree/\"` on "
           "every storage write.",
)
_declare(
    "system/query", serves=True, own=[],
    reason="serves caller-directed paths; its serve bound WAS the default — "
           "one of the three go's gate went red on.",
)
_declare(
    "system/history", serves=True,
    own=[_g(["system/tree"], ["put"], ["system/history/head/*"])],
    reason="serves caller-directed paths; go's gate went red here. Its own "
           "grant is the recorder's (core -C Am. 8 §14, G-10c-R1): the "
           "transition it binds at `system/history/head{uri}`, nothing else.",
)
_declare(
    "system/compute", serves=True,
    own=[_g(["system/tree"], ["put"], ["system/compute/processes/*"])],
    reason="serves caller-directed paths; go's gate went red here. Its own "
           "grant is its bookkeeping's (core -C Am. 8 §14, G-10c-R1): a "
           "freeze rewrites the installation record at "
           "`system/compute/processes/*` (go's list). A result is the "
           "installer's path, written on the installation grant re-verified "
           "at every re-evaluation (arch -10-s G-10g-3), never on this. The "
           "grant an entity-native handler evaluates under is that handler's "
           "own, so this widens no evaluation.",
)
_declare(
    "system/local-files", serves=True, own=[],
    reason="serves caller-directed paths under its configured root.",
)
_declare(
    "system/quorum", serves=True, own=[],
    reason="⭐ **`:update` and `:publish` bind at an event path the handler "
           "DERIVES** — `system/quorum/{hex(q)}/event/{hex(att)}` (§7) — so "
           "that path is touched in service of the caller's request and §6.8 "
           "row 1 applies to it. Its entry used to read *\"pure over the "
           "votes it is handed: it reaches no path\"*, which was true only "
           "while nothing authorized the derived path: the handler compared "
           "the resource target against it instead, and a caller cannot name "
           "a path containing the hash of an attestation that does not exist "
           "yet (SA-PY-102). ⛔ **With no declaration the serve bound is the "
           "empty own grant, which admits nothing**, so the first build of "
           "that authorization refused every wire `update` and `publish` "
           "`403 capability_denied` — six rows of go's gate. rust hit the "
           "same trap at the same item and declared the same bound. Its own "
           "grant stays empty: the authority is the caller's.",
)

_declare(
    "system/identity", serves=True,
    own=[
        _g(["system/tree"], ["put"], [
            "system/identity/events/*",
            "system/identity/granted-controller-caps/*",
            "system/capability/grants/identity/peer-to-controller/*",
            "system/capability/issued/*",
            "/*/system/signature/*",
            "/*/system/identity/internal/cert/*",
            "/*/system/identity/public/cert/*",
            "/*/system/identity/relationships/*",
            "system/identity/contacts/*",
            # No quorum path (binding-admits §23.5): the arrival pass seeds a
            # contact's anchor from a `quorum-publish` that verifies and
            # never unbinds one that does not. It unbound them, in any
            # namespace, until 2026-12-13; go never did.
        ]),
        _g(["system/capability"], ["revoke"], ["system/capability/revocations/*"]),
    ],
    reason="⭐ **Every path IDENTITY binds for a caller is DERIVED** — §5.3's "
           "tier paths, a lifecycle event's canonical path, "
           "`publish_attestation`'s new path — each containing the hash of an "
           "attestation the handler itself authors, so §6.8 row 1 applies to "
           "all of them (companion item 45). ⛔ **This handler had ZERO "
           "`check_caller_permission` call sites**, so until DRAFT 14 the "
           "caller's authority over those paths was never consulted: a "
           "fail-open against landed core, which go found by reading its own "
           "`ext/identity` and arch then asked rust and py to check. It had "
           "no serve bound because its entry reasoned that writing *under the "
           "caller's authority* meant it needed none — and that is the "
           "condition row 1 governs, not an exemption from it. ⚠ **With no "
           "declaration the ceiling is the empty own grant, which admits "
           "nothing**, so adding the checks without this line would refuse "
           "every `create_attestation` — the trap rust hit on item 44 and go "
           "hit on item 45. What it binds for a caller stays under the "
           "caller's authority. ⭐ **Its own grant is its own code's** (core "
           "-C Am. 8 §14, G-10c-R1): the arrival pass, the revocation sweep "
           "and the `peer_config` link cascade write through "
           "`entity_core.storage.own_code` under exactly this — its event "
           "log, the caps it mints, indexes and records as issued, the "
           "signatures it keeps, the cert and relationship bindings an "
           "arrival unbinds in any namespace, and `revoke` (never tree `put`) "
           "over `revocations/*` (arch -10-s G-10g-1). go declares the same "
           "paths (`ext/identity/own_code_scope.go`). The bound also has to cover `system/quorum/*` under "
           "`system/quorum` `create`, because `create_quorum` composes into "
           "QUORUM's namespace and is checked in QUORUM's frame; the "
           "serve-any-caller-path bound covers that by construction rather "
           "than by a second entry.",
)

_declare(
    "system/role", bound=[],
    own=[
        _g(["system/tree"], ["get", "put"],
           ["system/role/*", "system/capability/grants/role-derived/*"]),
        _g(["system/capability"], ["revoke"], ["system/capability/revocations/*"]),
    ],
    reason="ROLE draft R4 (§4.1's `internal_scope`, verbatim): its records, "
           "the tokens it stores, and the markers of §5.5, §6.1 and §6.4.1 run "
           "under this grant (core §6.8 row 2). ROLE only ever ADDS markers, "
           "so it holds `revoke` over `revocations/*` and never tree `put` "
           "there — `put` there is administration (core §6.2). No "
           "`system/signature/*`: the signature it keeps is the peer's own "
           "`keep` through the execution context (Am. 1 §8.3), and ROLE never "
           "unbinds it. The serve bound is declared empty so it does not move "
           "(go declared the same). Enforced on ROLE's own code — the "
           "exclusion sweep writes through `entity_core.storage.own_code` "
           "(core -C Am. 8 §14, G-10c-R1).",
)

# --- the handlers that sub-dispatch, and therefore need authority -----------
#
# Each of these makes a dispatch of its own, so `ctx.handler_grant` is read as
# the authority for it. Declared narrowly: this is the signed grant.

_declare(
    "system/type", serves=True,
    own=[_g(["*"], ["validate"], ["/*/*"])],
    reason="constraint dispatch: `validate` on any handler (go's table).",
)
_declare(
    "system/content", serves=True,
    own=[_g(["*"], ["try"], ["/*/*"])],
    reason="the miss hook sub-dispatches `try` to a substitute (go's table).",
)
_declare(
    "system/clock", serves=True,
    own=[
        _g(["system/subscription"], ["subscribe"], ["system/clock/tick/*"]),
        _g(["system/tree"], ["put"],
           ["system/clock/logical", "system/clock/vector", "system/clock/hlc"]),
    ],
    reason="`tick` delegates through a subscription (go's table). The second "
           "entry is advancement's, CLOCK's own code (core -C Am. 8 §14, "
           "G-10c-R1): the three clock states it binds on every write (go "
           "`OwnCodePaths`).",
)
_declare(
    "system/inbox", serves=True,
    own=[_g(["system/continuation"], ["advance"], ["/*/*"])],
    reason="a receive advances a continuation (go's table). ⚠ At go this "
           "handler's grant was ALSO what subscription delivery presented as "
           "its caller capability, and *\"that only worked because the inbox "
           "held the default\"*; delivery presents its own grant now.",
)
_declare(
    "system/subscription", bound=subscription_serve_bound(),
    own=[
        _g(["*"], ["receive"], ["/*/*"]),
        _g(["system/tree"], ["put"],
           ["system/runtime/chain-errors/*", "system/subscription/*"]),
    ],
    reason="delivery dispatches `receive` at the subscriber's handler, "
           "presenting the deliver token, and this grant is only the ceiling "
           "on what may be sent (`ceiling_pattern`). The second entry is the "
           "engine's own code (core -C Am. 8 §14, G-10c-R1): the §4.7 `lost` "
           "markers it binds and the records a termination removes (go's "
           "list). It covers no `receive`, so it widens no delivery.",
)
_declare(
    "system/revision", serves=True,
    own=[
        _g(["system/tree"], ["put"], ["system/revision/*", "system/tree/tracking-config/*"]),
        # FOLLOWING §17.1 (Amendment 7): a pull's remote is its caller's
        # argument, so the outbound reach names every peer. It widens nothing:
        # the caller's `pull` is judged first, the remote judges the fetch,
        # and what lands is admitted under the caller's capability (§9.5).
        # Without it py's own gate refused every pull before asking the remote.
        _g_at_any_peer(["system/revision"], ["fetch", "fetch-entities"], ["/*/*"]),
    ],
    reason="⭐ **Its own code's writes, and its pull's outbound fetch** (core -C Am. 8 "
           "§14, G-10c-R1): auto-version advances head and branch under "
           "`system/revision/{ph}/` (§9.5); `system/tree/tracking-config/*` is "
           "§9.5's addition for §6.1's config hook (rust R-10d-1; arch -10-s "
           "§3m). It was tree `get`/`put`/`merge` on `/*/*`, which would have "
           "let the own-code judge refuse nothing. ⚠ Narrowing it moved no "
           "local row (the entry carries no `peers`, and the merge strategy "
           "runs on the caller's capability); the cross-peer pull and push "
           "rows are the gate's to confirm. go's entry 3 is the same.",
)
_declare(
    "system/network", serves=True,
    own=[
        _g(
            # No `system/protocol/connect` and no `close`: they were the
            # `connect:close` EXECUTE, which NETWORK revision 4 retired —
            # `close` ends a session by core §4.0's `CLOSE` (2026-12-13).
            ["system/subscription", "system/continuation",
             "system/inbox", "system/network"],
            # ⚠ **It names its OWN operations, and that is the surprise.**
            # The resubscribe continuation drives a **delayed self-advance**
            # back into this handler, so the grant has to cover
            # `maintain-peer`, `reconnect` and `restore-subscriptions` and
            # `system/network` has to name itself. Enumerated from the
            # operation dispatch at `network.py:399` rather than guessed:
            # each missing one surfaced as its own `403` on the next run, and
            # the symptom of the first was **zero dials** — the graph
            # silently stops reacting to a demotion, which is a worse
            # failure than the stall those rows were written for.
            ["subscribe", "unsubscribe", "advance", "receive",
             "maintain-peer", "release-peer", "status", "reconnect",
             "restore-subscriptions", "observe-address",
             "check-reachability"],
            ["/*/*"],
        ),
    ],
    reason="⭐ **The one built-in here that reads its own grant in BOTH of "
           "go's senses at once.** `_subscribe_lifecycle` calls "
           "`ctx.execute_with_capability('system/subscription', "
           "'subscribe', …)` — so the grant is (a) the **authority** for "
           "that sub-dispatch — and passes "
           "`propagated_caller_capability=ctx.handler_grant`, so it is also "
           "(c) **a handler presenting its own grant as a caller "
           "capability**, which is the class go found in subscription "
           "delivery. The presentation is deliberate and load-bearing: §5.3 "
           "records `subscriber_identity` from the caller capability's "
           "`grantee`, and a handler grant is self-granted (granter == "
           "grantee == this peer), which is what makes these lifecycle "
           "subscriptions genuinely self-owned rather than owned by "
           "whichever remote happened to drive `maintain-peer`. Symptom "
           "when the default went: `403 \"Capability doesn't allow "
           "subscribe on handler system/subscription/\"` across seven "
           "network-lifecycle rows.",
)
_declare(
    "system/relay",
    own=[
        _g_at_any_peer(["system/relay"], ["forward"], ["/*/*"]),
        # RELAY v1.6 §3.1.1 — the terminal hop authors `system/inbox:receive`
        # at the destination's declared inbox. go declares the same entry
        # (`ext/relay/relay.go` Manifest InternalScope); the destination's
        # grant, delivered on connect, answers WHERE (§3.5).
        _g_at_any_peer(
            ["system/inbox"], ["receive"], ["/*/system/inbox", "/*/system/inbox/*"],
        ),
    ],
    reason="⛔ **RELAY HAS TWO HOPS AND THIS ENTRY USED TO DESCRIBE ONE OF "
           "THEM.** It read *\"the terminal hop re-enters the destination's "
           "own inbound EXECUTE entrypoint; it authors nothing\"* — true, and "
           "the whole reason an empty grant looked right. The **intermediate** "
           "hop (§3.1.1) authors a NEW `forward-request` EXECUTE naming the "
           "next relay and sends it with `ctx.execute`, so §1.4 PD-2 reads "
           "this grant as the authority for it, on all four dimensions. With "
           "none, every intermediate hop was refused `403` before the dial.\n"
           "        ⚠ **It is the one built-in here that declares `peers`, "
           "because its function is dispatch at a peer it is HANDED** — the "
           "next hop comes from the source route, the route table or the "
           "caller, and no scope written at build time can enumerate them. "
           "Dimensions 1-2 are what bound it: `system/relay`, `forward`, and "
           "nothing else, at any peer. The abuse bound is where RELAY §5.2 "
           "puts it — *\"each relay in `route` independently enforces "
           "`relay-forward`\"* — i.e. at the NEXT hop's inbound check, not at "
           "our Dimension 4.\n"
           "        ⭐ **No local test could see this and five cohort rows "
           "could.** Every in-tree row for the intermediate hop stubs "
           "`ctx.execute`, so all of them scored the stub; PASS 7 drives a "
           "real second peer. A stub dispatcher cannot be evidence about the "
           "dispatcher.\n"
           "        ⚠ **THE REASON ABOVE IS NO LONGER WHY THIS ENTRY IS "
           "WIDE, AND BOTH HALVES OF ITS RETIREMENT CONDITION ARE NOW "
           "DISCHARGED.** *\"No scope written at build time can enumerate "
           "the next hop\"* was true only because the PD-2 gate ran BEFORE "
           "the connection existed, so the target's own `authenticate` "
           "grant — which names the next hop exactly, and which §6.9a.2 "
           "makes PD-2's presented credential — could never reach the gate. "
           "That ordering is fixed (`Peer._target_minted_credential`, "
           "post-0.8.3.29 DRAFT 2 §5), so a NARROW grant here functions: "
           "measured, narrowing this entry to `_g(...)` breaks exactly ONE "
           "row, and that row calls `_authorize_outbound_sub_dispatch` "
           "directly and so cannot see the credential the dispatch entry "
           "point fetches.\n"
           "        ⭐ **The blocker that kept it wide is GONE, as of "
           "2026-10-21.** It was `SA-PY-98`: §6.2.1's fallback fires on an "
           "UNREACHABLE next hop, and with a narrow grant the gate denied "
           "first, so the caller got `403` where §6.2.1 wants "
           "`queued-fallback`. **arch ruled it as C-4** — *\"a connect that "
           "fails ends before the gate: unreachable, never 403\"* "
           "(`ROUTING-2026-10-20-b` §1) — and it is built. **And the row "
           "that was owed exists**: "
           "`tests/integration/test_relay.py::"
           "test_an_unreachable_intermediate_hop_falls_back_under_a_narrow_"
           "grant` drives an unreachable intermediate hop through the real "
           "`_dispatch_local_execute` under the narrow grant, where every "
           "other fallback row in this tree (`srcr5` included) stubs "
           "`ctx.execute` and never reaches the gate at all.\n"
           "        **So the width is now a POSTURE and nothing else, and "
           "what is owed is a measurement rather than a ruling.** arch rules "
           "the open-relay posture conformant either way "
           "(`ROUTING-2026-10-19-a` §3, P-19-G), so narrowing is this seat's "
           "call. It is not taken in the cycle-closing round because every "
           "intermediate hop would then depend on the NEXT hop's minted "
           "grant covering `system/relay`:`forward`, which is a cross-peer "
           "fact no local row can establish: **the evidence it needs is a "
           "cohort gate run with this entry narrowed**, and a red PASS 7 "
           "there would be a finding about what peers grant rather than "
           "about this declaration. Narrow it, run the gate, and keep "
           "whichever the measurement supports — but do not narrow it "
           "without running the gate.",
)
_declare(
    "system/discovery",
    own=[_g(["system/tree"], ["put"], ["system/discovery/candidate/*"])],
    reason="announce and browse act on its own subtree; it makes no "
           "sub-dispatch and serves no caller-named path under its own grant. "
           "Its grant is the candidate surface's (core -C Am. 8 §14, "
           "G-10c-R1): scan observations, goodbyes and successors, written "
           "by its own code at `system/discovery/candidate/*` (go's list).",
)
_declare(
    "system/continuation", serves=True,
    own=[_g(["*"], ["*"], ["/*/*"])],
    reason="⚠ **The whole space, and the reason is a reading only go holds "
           "so far.** Landed §5.2 E1 gates dimensions 1-3 of every OUTBOUND "
           "sub-dispatch on the executing handler's own grant, and a "
           "continuation dispatches whatever its installer authorized under "
           "its `dispatch_capability`. So either this handler declares "
           "everything or no cross-peer continuation can run. go's "
           "`rexec_delivered` went red on exactly this and go asked arch to "
           "rule (its §4.1 ask). We build it the same way so the cohort is "
           "not split, and the ask is live.",
)

# --- everything else declares nothing ---------------------------------------
#
# A handler that neither sub-dispatches nor serves a path under its own grant
# gets an empty grant and a serve bound that admits nothing, which is exactly
# what revision 14 §5 says. They are listed rather than defaulted so that a
# reader can tell *"nobody has looked at this"* from *"this was checked and
# needs nothing"* — the distinction go's table makes with its last row.

for _pattern, _why in (
    ("system/handler", "its writes are its own; it neither sub-dispatches "
                       "nor serves a caller-directed path under its grant. "
                       "⚠ Its `unregister` refuses a path holding no "
                       "`system/handler` entity, which is the handler's own "
                       "check and not a grant — keystone's §3.3.4 question."),
    ("system/capability", "writes markers and policy entries under the "
                          "caller's authority; see go's §4.2 ask about "
                          "whether a built-in's direct writes must be inside "
                          "its own grant."),
    # `system/identity` is declared below, not here — its entry read *"its
    # attestation and revocation cascade write the tree directly, under the
    # caller's authority; it makes no sub-dispatch"*, which named the right
    # fact and drew the wrong conclusion: *under the caller's authority* is
    # precisely §6.8 row 1, and row 1's ceiling is the serve bound. With none,
    # the ceiling is the empty own grant and every derived write refuses.
    # Companion item 45. See its entry.
    ("system/attestation", "pure over the entity and signatures it is handed: it reaches no path of its own."),
    ("system/registry", "writes its own subtree directly."),
    # `system/relay` is declared below, not here — the reason it sat in this
    # list was true of ONE of its two hops. See its entry.
    # `system/network` is declared below, not here — it is the one built-in
    # at this seat that reads its own grant in BOTH of go's senses at once.
    # `system/quorum` is declared above, not here — its entry read *"pure
    # over the votes it is handed: it reaches no path and dispatches
    # nothing"*, which stopped being true when `:update` and `:publish`
    # started authorizing the event path they derive. See its entry.
    ("system/substitute", "pure: it answers a `try`, it does not dispatch."),
):
    _declare(_pattern, own=[], reason=_why)


#: ``pattern -> reason``, for the gate test and for a reader asking *why*.
BUILTIN_SCOPE_REASONS: dict[str, str] = {
    pattern: reason for pattern, (_m, _o, reason) in _DECLARATIONS.items()
}


def declared_scopes_for(
    pattern: str,
) -> tuple[list[Grant] | None, list[Grant] | None] | None:
    """``(max_scope, internal_scope)`` for a built-in, or ``None``.

    ``None`` means this pattern is not a declared built-in — a handler an
    application registered, which gets whatever it passed to
    ``with_handler`` and, failing that, an empty grant like any other
    undeclared handler.
    """
    found = _DECLARATIONS.get(pattern)
    if found is None:
        return None
    max_scope, internal_scope, _reason = found
    return max_scope, internal_scope
