# Concepts

Five ideas explain most of Strike.

## 1. The finding is the central object

A coding agent's central object is the file. A proof agent's is the proof state.
Strike's is the *finding*, and it moves through a lifecycle:

```
hypothesized -> contested -> survived -> deduped -> proven -> patched -> validated
      |             |               |                            |
      +-------------+-> refuted     +-> (the next stage's work)  +-> unprovable
```

| State | Meaning |
|---|---|
| `hypothesized` | Scan produced it, nobody has argued about it yet |
| `contested` | in front of the Validate panel, or split by it |
| `survived` | the panel confirmed it: the next stage's work |
| `refuted` | the panel rejected it (kept, never deleted) |
| `deduped` | collapsed into another finding |
| `proven` | Prove built an input that triggers it |
| `unprovable` | Prove honestly failed, or the bug class admits no PoC |
| `patched` | a candidate fix exists |
| `validated` | the patch was checked, ready for human audit |

Refuted findings are ranked to the bottom of the board but never hidden. A
hidden refutation is an invisible wrong decision, and that is the failure mode
that quietly costs you a real vulnerability.

## 2. Findings are stored as events, not as records

`findings.jsonl` is append-only. Current state is a fold over the log.

This matters because Scan fans out one worker per function and Validate one
panel per finding, so many workers write at the same time. A single mutable
`findings.json` would lose writes to read-modify-write races, and a lost finding
looks exactly like a finding that was never made. Appending a line has no
lost-update failure mode.

It also means repair is read-side. A bad reducer can be fixed and the log
replayed. The evidence is never overwritten.

Reads tolerate a torn final line, because a worker killed mid-write should cost
you that one event, not the whole run.

## 3. The panel is only as good as its diversity

Validate is a debate between models, and the load-bearing property is that they
are *different* models. Two personas backed by one model are correlated
reasoners. They make the same mistake for the same reason, so their debate
filters very little while producing a confidence number that looks exactly like
one that was earned.

Two consequences are built in:

- `tally()` groups votes by model, not by voter. Two personas of one model that
  both affirm count as one affirmation. A model split against itself abstains,
  which is the honest reading of an internal disagreement.
- A run where no model independent of the auditor is live is reported as
  *degraded* at every launch, and its panel report leads with the caveat
  rather than burying it.

The panel that votes on a finding is the models behind the `counterpoint` and
`debater` roles, deduplicated by model. The auditor is not a voter — its vote
is the finding. Voters see the code and the claim and nothing of the claimant
(no auditor name, no rationale, no other votes), and they run in parallel
rather than in sequence: a vote cast after reading another voter's argument is
anchored, and an anchored panel filters nothing.

The decision rule, and why it is shaped the way it is: a finding is decided
only on a **complete panel** (every configured voter cast a vote; a voter whose
endpoint died has not voted, and "not voted" is never a vote against). On a
complete panel, affirm outvoting refute is `survived`, refute outvoting affirm
is `refuted`, and a tie or an all-abstain panel stays `contested` — genuinely
split, named in the report, re-runnable with `--redo`. The asymmetry is
deliberate: a finding that wrongly survives costs a containerised Prove that
fails honestly; a finding that wrongly refutes is the failure mode that quietly
costs a real vulnerability. Refutation has the higher bar.

Roles are assigned from whatever is live:

| Role | Preference order |
|---|---|
| `auditor` | glm-5.2, deepseek-v4-flash, qwen3.6, qwen3.8 |
| `counterpoint` | deepseek-v4-flash, glm-5.2, qwen3.6, qwen3.8 |
| `debater` | qwen3.6, qwen3.8, deepseek-v4-flash, glm-5.2 |
| `triage` | lfm2.5, qwen3.6, qwen3.8, deepseek-v4-flash, glm-5.2 |

The counterpoint is never allowed to be the same model as the auditor.

## 4. Agreement is measured with kappa, not raw agreement

On a corpus that is 90% false positives, two raters who always say "false
positive" agree 90% of the time while carrying no information whatsoever. Raw
agreement calls that excellent. Cohen's kappa corrects for agreement expected by
chance and correctly calls it zero.

Anything reporting panel agreement uses kappa — pairwise, between models, over
the findings **both models voted on**, with its n stated, and computed over the
whole panel record on disk rather than one run's slice of it. A model that
failed on every finding of a pair contributes no number at all, and a panel
with one distinct model reports no agreement number: with one model there is
nothing to measure agreement *between*, and a number there would read as
evidence of independence the panel does not have.

## 5. An auditor is a bug class plus the discipline that class needs

Scan does not ask a model to "find security bugs in this function". The baseline
did exactly that and found 3 of 6 planted bugs, and the three it missed were
each a different *kind* of reasoning: error-path lifetime tracking, size
arithmetic, and taint reaching a shell. One prompt covering all three gets one
shallow pass at each.

So an auditor is a specific checklist with a turn budget and a tool allowlist:

| Auditor | Runs on | Looks for |
|---|---|---|
| `memory` | every C function | out-of-bounds, off-by-one, bound arithmetic |
| `lifetime` | functions that free or allocate | double free, UAF, dangling on error paths |
| `arithmetic` | functions that allocate, copy or parse numbers | overflow, truncation, sign errors in sizes |
| `injection` | functions that exec, format, query or deserialize | command, format-string, SQL, code injection |
| `dataflow` | every Python function | untrusted input reaching a dangerous operation |

Specialists are gated on the sinks Prepare already found, which puts the
expensive passes where the sink table says the danger is.

**But sink-gating alone is a trap**, and the corpus is the proof. The planted
off-by-one in `cfg_get` (`i <= cfg->count`) touches no sink at all: its threat
priority is 0 and it sorts dead last. A purely sink-driven fan-out would reach it
never, and the miss would be invisible — the run would report full coverage of
everything it had decided was worth covering. That is why one auditor per
language is *universal* and runs on every function regardless. The sink table
decides where extra effort goes; it is not allowed to decide where we look.

Two things follow from a per-function unit of work:

- **The auditor must be able to see its neighbours**, in both directions. A
  bound enforced in the only caller makes a local "unchecked length" a false
  positive; a pointer left dangling here becomes a double free only somewhere
  else. Two of the three baseline misses were interprocedural in exactly this
  way.
- **Callers and callees are not enough.** `cfg_grow` leaves `cfg->entries`
  dangling and `cfg_close` frees it again, and the two functions have no call
  edge between them in either direction — they are related only by the field
  they share. Hence `strike_search`, which finds relationships the call graph
  cannot express.

Coverage is recorded per (function, auditor) pair, whether or not it produced a
finding, because "audited and clean" and "never audited" are different facts and
only one of them is a result. Failed passes are recorded too but do **not** count
as coverage, so a dead endpoint mid-run becomes a retry rather than a permanent
blind spot in a report that claims to have looked everywhere.

## How the pieces fit

```
bin/strike                launcher, config dir, panel wiring
   |
   v
pi agent loop  <--------  extensions/strike/index.ts
   |                        registers tools, commands, the board widget
   |
   +-- findings.ts         event log, fold, tally, kappa
   +-- board.ts            pinned board above the editor
   +-- panel.ts            role -> live model
   +-- session.ts          the real createAgentSession factory (the test seam)
   +-- prepare/            the knowledge base (slice 2)
   |   +-- index.ts         assemble the KB; truncate git history
   |   +-- repomap.ts       what files exist, their language, entrypoints
   |   +-- symbols.ts       function index (the unit of work for Scan)
   |   +-- callgraph.ts     who calls whom, reachability from a main
   |   +-- threat.ts        sink classifier -> per-function risk + CWE, ranked
   +-- scan/               the fan-out (slice 3)
   |   +-- auditors.ts      the registry: bug class -> checklist, budget, gating
   |   +-- view.ts          numbered source, neighbours, search, the task prompt
   |   +-- worker.ts        one auditor x one function as a nested pi session
   |   +-- index.ts         queue, concurrency, resume, the scan report
   +-- validate/           the panel (slice 4)
       +-- voter.ts         one blind voter x one finding as a nested session
       +-- index.ts         queue, decision rule, kappa, the panel report

Prepare runs once per repo and produces the `units` Scan fans out over: every
function, tagged with whether it is reachable from an entrypoint, which sinks
its body touches, and a priority that sends a fixed audit budget where a human
would look first. It is wired so the board's prepare stage goes `done` on
session start (no model or network needed), and `/strike prepare` reports the
summary.

eval/
   +-- harness/leakage.ts  refuses to score a contaminated target
   +-- harness/score.ts    recall, precision, kappa
   +-- run.ts              gate first, then score
   +-- scan.ts             gate, scan, then score — headless
```

Scan is where pi's missing task layer gets built. pi ships no task, plan or
subagent tool, so the tool allowlist, the turn budget, the stop condition and the
shared state are all Strike's. A pass is a nested `createAgentSession` with
`noTools: "all"` and exactly four custom tools, none of which writes or executes
anything; the budget is enforced by counting `turn_start` and calling
`session.abort()`, because nothing in pi does that for you. Tools are built fresh
per pass rather than registered once — a single tool reading a mutable "current
job" would misattribute findings the moment two passes overlap, and a finding
filed against the wrong function is invisible in the output.

Validate reuses the same primitives with a different unit of work: the finding
instead of the function, and a panel of blind voters instead of one auditor.
The blinding rule is the load-bearing part — a voter sees the code and the
claim, built from the finding's own fields, and never the claimant's identity
or reasoning, because a vote cast after reading the claimant's argument
re-derives the claim instead of testing it. Voters run in parallel (a
sequential debate is the same anchoring through a different door), each gets
the same four-tool shape with `strike_vote` in place of `strike_finding_add`,
and a finding is decided only on a complete panel, so an endpoint dying
mid-panel becomes a retry rather than a refutation that never had a quorum.

## Why the board is pinned

The state that matters in a security review (what is still contested, what
survived, what proved out) is not in the conversation, and in a scrolling
transcript it appears once and is gone by the next tool call. So the board sits
above the editor and the transcript stays what it actually is: a log of how we
got here.

The board is rendered as pure functions, which is why its tests need no
terminal. The invariant they enforce is that no line exceeds the width it was
given, because a line one column too wide wraps, and a wrapped widget forces pi
to redraw the whole transcript on every pipeline event.
