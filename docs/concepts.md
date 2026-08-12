# Concepts

Four ideas explain most of Strike.

## 1. The finding is the central object

A coding agent's central object is the file. A proof agent's is the proof state.
Strike's is the *finding*, and it moves through a lifecycle:

```
hypothesized -> contested -> deduped -> proven -> patched -> validated
      |             |                      |
      +-------------+-> refuted            +-> unprovable
```

| State | Meaning |
|---|---|
| `hypothesized` | Scan produced it, nobody has argued about it yet |
| `contested` | in front of the Validate panel |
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
- A run where only one distinct model is live is reported as *degraded* at every
  launch, rather than quietly producing numbers.

Roles are assigned from whatever is live:

| Role | Preference order |
|---|---|
| `auditor` | glm-5.2, deepseek-v4-flash, qwen3.6 |
| `counterpoint` | deepseek-v4-flash, glm-5.2, qwen3.6 |
| `debater` | qwen3.6, deepseek-v4-flash, glm-5.2 |
| `triage` | lfm2.5, qwen3.6, deepseek-v4-flash, glm-5.2 |

The counterpoint is never allowed to be the same model as the auditor.

## 4. Agreement is measured with kappa, not raw agreement

On a corpus that is 90% false positives, two raters who always say "false
positive" agree 90% of the time while carrying no information whatsoever. Raw
agreement calls that excellent. Cohen's kappa corrects for agreement expected by
chance and correctly calls it zero.

Anything reporting panel agreement uses kappa.

## How the pieces fit

```
bin/strike                launcher, config dir, panel wiring
   |
   v
pi agent loop  <--------  extensions/strike/index.ts
   |                        registers tools, commands, the board widget
   |
   +-- findings.ts         event log, fold, tally
   +-- board.ts            pinned board above the editor
   +-- panel.ts            role -> live model
   +-- prepare/            the knowledge base (slice 2)
       +-- index.ts         assemble the KB; truncate git history
       +-- repomap.ts       what files exist, their language, entrypoints
       +-- symbols.ts       function index (the unit of work for Scan)
       +-- callgraph.ts     who calls whom, reachability from a main
       +-- threat.ts        sink classifier -> per-function risk + CWE, ranked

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
```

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
