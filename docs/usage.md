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
| `/strike panel` | which model plays which role, and every endpoint's status |

## Tools the model can call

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
```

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

**"the panel is degraded."** Only one distinct model is live, so Validate cannot
run an independent counterpoint. Findings still get produced; their agreement
numbers just do not mean what they appear to mean.
