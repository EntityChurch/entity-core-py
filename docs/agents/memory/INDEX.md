# Memory — index

**Everything this repo has learned that is not yet a check.** Read the row that
matches what you are about to do; you are not expected to read all of it.

`AGENTS.md` answers *how do I work here today?* — read in full, every session.
This directory answers *what would I otherwise rediscover the hard way?* — read by
index, on demand.

| file | open it when | entries |
|---|---|---|
| [`ROUTED-CLAIMS-ABOUT-US.md`](ROUTED-CLAIMS-ABOUT-US.md) | A packet, ruling or fold arrived and you are about to act on it. | 23 |
| [`FILING-AND-ARGUING-UPSTREAM.md`](FILING-AND-ARGUING-UPSTREAM.md) | You are routing a finding out, answering a poll, or holding on a ruling. | 30 |
| [`SPEC-READING-AND-CENSUS.md`](SPEC-READING-AND-CENSUS.md) | You are implementing a normative rule or walking an error table. | 38 |
| [`TESTING-FIXTURES-AND-MUTATION.md`](TESTING-FIXTURES-AND-MUTATION.md) | You are writing a test, building a probe, or citing a result. | 77 |
| [`AUTHORIZATION-AND-CAPABILITIES.md`](AUTHORIZATION-AND-CAPABILITIES.md) | You are touching a grant, a scope matcher or a permission check. | 63 |
| [`WIRE-ENCODING-AND-ENTITY-FIDELITY.md`](WIRE-ENCODING-AND-ENTITY-FIDELITY.md) | You are touching ECF, hashing, the codec or a wire literal. | 22 |
| [`SDK-HANDLERS-AND-DISPATCH.md`](SDK-HANDLERS-AND-DISPATCH.md) | You are wrapping a handler operation, or changing the dispatcher. | 13 |
| [`PEERS-PORTS-AND-THE-VALIDATOR.md`](PEERS-PORTS-AND-THE-VALIDATOR.md) | You are starting a peer or citing a validator number. | 18 |
| [`BUILD-TOOLCHAIN-AND-ENVIRONMENT.md`](BUILD-TOOLCHAIN-AND-ENVIRONMENT.md) | The build or the tooling is behaving oddly. | 11 |

⚠ **Measured, 2026-11-03 after the DRAFT 13 cut** (**295** total, +11 — one of them moved in from `AGENTS.md`, which sits 60 bytes under its 30 KiB cap), one count per top-level
entry and reproducible in one command — **and the command has to exclude this file**:

```
for f in docs/agents/memory/*.md; do [ "$(basename $f)" = INDEX.md ] || grep -c '^- ' $f; done
```

**The `248` here on 2026-10-20 was three too many, and the three were this file's own
`Conventions` bullets.** The per-file column summed to 245 beside a total of 248 — the column
was right, the total was the column plus `INDEX.md`, and nothing said which files the glob
covered. *A reproducible number still needs its domain written down*, and a total that
disagrees with its own breakdown is the cheapest possible tell. **Re-run it when you add an
entry** — these counts were once stale by roughly a factor of two, written at the 2026-10-12
move and never moved again while the files grew.

---

## What an entry is

**What happens · why (the mechanism, not the symptom) · what to do**, with the
`file:line` or the command. Findable by the **symptom**, because that is what the
reader arrives with.

Most entries carry a dated provenance marker — `*Candidate, YYYY-MM-DD*` or
`***RATIFIED YYYY-MM-DD***`. That is the promotion ladder of `METHODOLOGY.md` §3,
not session narration: **candidate** means it bit us once and is being applied but
is not claimed to generalize; **ratified** means it bit us a second time in a
different shape. The date is the evidence's date and it is load-bearing.

## The rule that bounds this directory

> **An entry that could become a check SHOULD become one — and then it is deleted
> from here.**

Memory is where a finding waits *while it is still only prose*. It is not where
findings retire. The maintenance pass is not "trim the file"; it is, per entry:
*could a test, a lint rule, a build assertion or a gate make this impossible
instead of merely documented?* Most entries here already name an enforcement point
— those are the ones closest to leaving.

## Conventions

- **Superseded, not appended.** When the truth changes, rewrite the entry. Git
  holds the history.
- **Point at code.** An entry with no `file:line` decays into folklore the first
  time the code moves.
- **No secrets, ever** — name the `file:line` and describe the shape.
