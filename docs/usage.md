# Using Strike

## Start it

```bash
cd /path/to/repo-you-want-reviewed
/project/inniang/strike/bin/strike
```

The launcher does three things before pi starts:

1. points `PI_CODING_AGENT_DIR` at `~/.strike/agent`, so Strike never reads or
   writes pi's own config
2. symlinks the repo's `extensions/strike` into that config dir, so editing the
   repo edits the running agent
3. re-resolves the model panel against endpoints that are actually live

If no model is live it stops and tells you what to start. That is deliberate:
every stage needs at least one model, and failing at launch is clearer than
failing on the first turn.

## Commands

| Command | What it does |
|---|---|
| `/strike` | usage |
| `/strike list` | every finding with its state |
| `/strike show <id>` | one finding in full: hypothesis, evidence, votes |
| `/strike prepare` | summary of the knowledge base Build prepares for Scan |
| `/strike auditors` | the auditor registry: what each one looks for, and when it runs |
| `/strike scan` | run the Scan stage over the prepared functions |
| `/strike validate` | run the Validate panel over the findings on the board |
| `/strike panel` | which model plays which role, and every endpoint's status |

### `/strike scan`

```
/strike scan [--limit N] [--auditor NAME] [--unit KEY] [--concurrency N]
             [--resume] [--dry-run]
```

| Flag | Meaning |
|---|---|
| `--limit N` | audit only the top N functions by threat priority |
| `--auditor NAME` | restrict to one auditor (comma-separated for several) |
| `--unit KEY` | restrict to one function, as `file::name` |
| `--concurrency N` | passes in flight; defaults to the server's slot count |
| `--resume` | skip (function, auditor) pairs that already succeeded |
| `--dry-run` | print the queue and run nothing |

`--limit` caps **functions**, not passes: every applicable auditor still runs on
each function it keeps. Capping the pass list instead would always drop the same
auditors — the last ones in registry order — leaving a coverage hole with a
systematic shape that no summary number would reveal.

Concurrency defaults to what the endpoint reports at `/props`, which is `1` for
the llama.cpp servers here. Beyond the slot count requests queue rather than run
in parallel, so a bigger number buys no wall-clock and only widens the window for
a timeout. Fan-out here is a context-isolation device, not a parallelism one.

An unrecognised flag stops the command instead of being ignored: a mistyped
`--limt 5` that silently scans a whole repo is a surprising bill on a
single-slot server.

### `/strike validate`

```
/strike validate [--limit N] [--concurrency N] [--redo] [--dry-run]
```

| Flag | Meaning |
|---|---|
| `--limit N` | panel only the top N findings in board order |
| `--concurrency N` | voter sessions in flight; defaults to the sum of the voters' server slots |
| `--redo` | re-vote even where the model has already voted: for split panels |
| `--dry-run` | print the voter queue and run nothing |

There is no `--resume`, because resume is the default: a model that has voted on
a finding is not asked again. Re-asking is a decision, and it has a name.

The panel is the models behind the `counterpoint` and `debater` roles,
deduplicated by model — a model that holds two roles still gets one vote, and
the auditor is not a voter (it already voted; its vote is the finding). Every
voter sees the code and the claim, and nothing of the claimant: no auditor name,
no rationale, no other votes. That is the blinding rule, and it is structural —
the claim text is built from the finding's own fields.

A finding is decided only on a complete panel: every configured voter has cast
a vote. A voter whose endpoint died has not voted, and "not voted" is never
counted as a vote against. On a complete panel, affirm outvoting refute makes
the finding `survived`, refute outvoting affirm makes it `refuted`, and a tie
or an all-abstain panel leaves it `contested` with the split noted. Refuted
findings are kept and ranked to the bottom, never deleted: a wrong refutation
is the failure mode that quietly costs a real vulnerability.

A degraded panel (no model independent of the auditor is live) still runs — the
blind re-derivation is a self-consistency check, which is better than nothing —
but the report says so first, and no agreement number is reported, because a
number there would read as evidence of independence the panel does not have.

## Tools the model can call

Interactive triage:

| Tool | Purpose |
|---|---|
| `strike_finding_add` | record a candidate finding |
| `strike_finding_list` | list findings, optionally filtered by state |
| `strike_finding_vote` | cast a panel vote on a finding |

`strike_finding_add` requires the enclosing function name. That is not
bureaucracy. Models are poor line counters, and in the first baseline run two
correct findings landed about 80 lines from the truth while naming the right
function every time. The function is what identifies a finding when the line
number is wrong.

Inside a Scan pass an auditor gets a different, smaller set — built fresh per
pass and pinned to the function under review:

| Tool | Purpose |
|---|---|
| `strike_source` | read a file range, with the file's real line numbers |
| `strike_context` | the function's callers and callees |
| `strike_search` | every mention of a symbol, attributed to its function |
| `strike_finding_add` | record a defect, located against the symbol index |

There is no `bash`, `write` or `edit` in that list, and their absence is
structural (`noTools: "all"` plus an explicit allowlist) rather than prompted. An
auditor reading hostile code has no reason to run it; that is Prove's job, later,
in a container. `strike_source` also refuses paths outside the repo under
review, symlinks included.

`strike_search` exists because the call graph cannot express every relationship
that matters. The planted double free in the corpus is `cfg_grow` leaving
`cfg->entries` dangling and `cfg_close` freeing it again — and `cfg_close`
neither calls nor is called by `cfg_grow`. The two are related only by the field
they share, so an auditor limited to callers and callees could not reach the
evidence for a bug it had been told to find.

`strike_finding_add` enforces two things the prompt could only ask for, both of
them measured on the first full corpus run:

- **A finding may name a different function**, and defaults to the one under
  review. An auditor reading `cfg_open` followed the call and found the real
  overflow in `cfg_parse_line`; pinning the location to the unit would have filed
  a correct finding against the wrong function, and sent the fix to the wrong
  place. Whichever function is named is resolved in the symbol index and the line
  must fall inside *its* range — so the location is still read off the index and
  never counted by the model.
- **A clean verdict cannot be filed as a finding.** One pass recorded a CWE-787
  titled "no memory-safety defect in cfg_run_hook" — a false positive with a
  polite title, which still costs a panel review and still pushes real findings
  down the page. Being told that reporting nothing is fine did not prevent it, so
  the tool refuses it.

## Where a run lives

Runs are keyed by the directory being reviewed, not by the pi session, because
a review outlives the terminal it started in.

```
~/.strike/
  agent/                  Strike's own pi config (models.json, panel.json, sessions)
  runs/<target-path>/
    run.json              target, commit, start time
    findings.jsonl        append-only event log; state is a fold over it
```

To inspect a run without launching Strike:

```bash
cat ~/.strike/runs/<target>/findings.jsonl | jq .
```

## The eval harness

Score a run against a corpus case with a known answer key.

```bash
cd /project/inniang/strike

# gate only: is this target safe to score?
bun eval/run.ts libcfg --check-only

# gate, then score a run's findings
bun eval/run.ts libcfg --findings ~/.strike/runs/<target>/findings.jsonl

# gate, scan, and score in one go — no terminal needed
bun eval/scan.ts libcfg --fresh
bun eval/scan.ts libcfg --resume          # retry only what failed

# gate, panel the scan's findings, and measure what the panel changed
bun eval/validate.ts libcfg
bun eval/validate.ts libcfg --redo        # re-panel split findings
```

`eval/scan.ts` is how the Scan stage gets a number rather than a demo. It runs
the leakage gate *before* contacting a model, which also saves an hour of
inference on a run that could never have been scored. Findings land in
`eval/runs/<case>.findings.jsonl`.

`eval/validate.ts` is the same for Validate, and it reports the panel's effect
on the answer key in both directions: precision before and after (its job), and
how many REAL findings it refuted — a number that must stay zero, and which the
script exits non-zero the moment it does not. A panel that filters false
positives by also killing the real bugs has not filtered anything; it has hidden
the bugs.

The leakage gate always runs first and refuses to score when it trips. A number
produced from a target whose answer was reachable is worse than no number,
because it will be believed.

Output looks like this:

```
leakage gate: clean (libcfg)

case libcfg (c)
  recall     50.0%  (3/6 planted found)
  precision  100.0%  (3/3 reported were real)
  class acc  100.0%  (of found bugs, correct CWE)
  missed:
    grow-double-free CWE-415 src/cfg.c:78 ...
```

Refuted and deduplicated findings are excluded from scoring. They are not claims
the system is still making, so counting them as false positives would punish the
panel for doing its job.

A second finding on an already-credited bug is reported as a **duplicate**, not
as a false positive. It is a true statement about the code, so it counts toward
precision; it just does not count twice toward recall. This matters now that
several auditors run over the same function on purpose — the corpus's double free
is legitimately found by three of them, and scoring two as errors would report a
precision collapse caused by the system working. Collapsing duplicates is Dedup's
job, and until that stage exists the redundancy is reported as its own number.

## Running against a corpus case

Copy the target out of the corpus first, so the answer key beside it is not
reachable:

```bash
cp -r eval/corpus/libcfg/repo /tmp/target
cd /tmp/target
/project/inniang/strike/bin/strike
```

## Tests

```bash
cd /project/inniang/strike
/home/inniang/.bun/bin/bun test              # everything
/home/inniang/.bun/bin/bun test tests/leakage.test.ts
```

## When something looks broken

**"inference is down."** Usually it is not. The servers are SLURM jobs that move
nodes on every resubmit, and the recorded host goes stale silently. Run
`/strike panel` or re-launch; the wiring script reports each endpoint as `live`,
`loading`, `dead-job`, or `unreachable`. A `loading` endpoint means wait. A
`dead-job` means resubmit.

**"the panel is degraded."** No model independent of the auditor is live, so
Validate's votes are a self-consistency check rather than an independent
confirmation. Findings still get produced and still get panelled; the report
says what the votes do and do not mean, and no agreement number is reported.
Start a second lineage (the wiring script's panel preferences decide which live
model plays which role) and the next run is a real panel.
