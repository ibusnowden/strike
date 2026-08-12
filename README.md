# Strike

Multi-model agentic security review, on the pi agent loop.

Strike takes a repo and returns *proven* vulnerabilities. Not a list of things
a model found suspicious, but findings that survived an adversarial panel of
different models, got deduplicated, and (where the bug class allows) come with
an input that actually triggers them under a sanitizer.

The shape is Microsoft's Codename MDASH lifecycle (`docs/mdash-lifecycle.png`),
reimplemented against our local model fleet.

```
PREPARE -> SCAN -> VALIDATE -> DEDUP -> PROVE -> PATCH GEN -> PATCH VALIDATION
 recon   discovery filter FP  collapse   PoC      AutoFix       correctness
                                                                     |
                                                                  {audit}
```

Scope is defensive. Strike audits code you own or are authorized to test. The
Prove stage executes untrusted triggering inputs, so it runs in a container.

## Docs

| Page | What it covers |
|---|---|
| [docs/usage.md](docs/usage.md) | Running Strike, the commands, the eval harness |
| [docs/concepts.md](docs/concepts.md) | Findings, the panel, the board, how a run is stored |
| [ARCHITECTURE.md](ARCHITECTURE.md) | The full lifecycle and why it is built this way |
| [docs/pi-source-map.md](docs/pi-source-map.md) | What pi provides, read out of the installed tree |

## Run it

```bash
/project/inniang/strike/bin/strike        # from inside the repo you want reviewed
```

Strike is not a fork of pi. It runs the installed pi with
`PI_CODING_AGENT_DIR=~/.strike/agent`, so it gets its own extensions, sessions,
settings and models while `~/.pi/agent` is never touched. Upgrading pi upgrades
Strike for free.

Every launch re-resolves the model panel against endpoints that are actually
live, meaning the SLURM job is running *and* the endpoint answers. The
`current-*.env` files are not cleaned up when a job ends, so a host recorded
there can point at a machine that has been serving nothing for days.

## Status

| | Slice | State |
|---|---|---|
| 0 | Launcher, finding store, board, panel resolution | done, 37 tests |
| 1 | Eval harness, planted corpus, leakage gate | done, 90 tests |
| 2 | Prepare: repo map, symbol index, call graph, threat model | done, 141 tests |
| 3 | Scan: auditor registry, per-function fan-out | done, 239 tests; 6/6 recall |
| 4 | Validate: multi-model panel, kappa calibrated | blocked on a second model |
| 5 | Dedup: patch-based grouping | |
| 6 | Prove: podman sandbox, sanitizer, PoC | |
| 7 | Patch gen and validation | |

### Measured on the `libcfg` corpus

**Baseline** — one generic single-model audit pass. No pipeline, no panel,
DeepSeek-V4-Flash alone:

```
recall     50.0%  (3/6 planted found)
precision  100.0%  (3/3 reported were real)
class acc  100.0%  (of found bugs, correct CWE)
```

It missed the double free on the realloc failure path, the integer overflow in
`cfg_alloc_array`, and the command injection in `cfg_run_hook`.

**Scan** — the same model, four specialised auditors, 29 passes over 12
functions in 21 minutes (`bun eval/scan.ts libcfg --fresh`):

```
recall     100.0%  (6/6 planted found)
precision  100.0%  (22/22 reported were real)
class acc  100.0%  (of found bugs, correct CWE)
duplicates 16 (correct, but restated) — Dedup's job
```

Both decoys were left alone. The same model that found 3 of 6 under one generic
prompt finds all 6 when each bug class gets the specific discipline it needs, and
when the auditor can read the neighbouring functions the bug actually spans.

Duplicates are the honest cost of that: 22 findings for 6 bugs, because several
auditors legitimately reach the same defect and all of them now file it against
the function that actually contains it. Collapsing them is slice 5. They are
reported as their own number rather than as false positives, because a correct
finding is not an error — scoring them as one reported a precision collapse
caused by the system working.

Two false-positive sources were found by running this and are now closed in the
tool rather than the prompt: auditors filing clean verdicts as findings (every
non-duplicate false positive in the first full run, decoy included — the analysis
was right each time, only the protocol failed), and cross-function findings being
stamped with the function under review instead of the one containing the bug.

## Layout

```
bin/strike              launcher: config dir, extension symlink, panel wiring
bin/wire_panel.py       resolve roles against LIVE endpoints -> models.json, panel.json
extensions/strike/
  index.ts              pi extension: run lifecycle, board, tools, /strike
  findings.ts           the central object: append-only event log plus fold
  board.ts              pinned board (pure, no terminal needed to test)
  panel.ts              role to model resolution
  prepare/
    index.ts            orchestration: assemble the KB, truncate history
    symbols.ts          function index: the exact unit Scan fans out over
    repomap.ts          file discovery, language classification, entrypoints
    callgraph.ts        who calls whom, and what is reachable from a main
    threat.ts           sink classifier -> per-function risk + CWE, ranked
  scan/
    auditors.ts         the registry: bug class -> checklist, budget, when it runs
    view.ts             numbered source, neighbours, search, the task prompt
    worker.ts           one auditor x one function as a nested pi session
    session.ts          the real createAgentSession factory (and the test seam)
    index.ts            queue, concurrency, resume, the scan report
eval/
  corpus/libcfg/        planted-vulnerability corpus, answer key outside the tree
  harness/leakage.ts    refuses to score a run whose answer was reachable
  harness/score.ts      recall, precision, Cohen's kappa
  run.ts                gate first, score second
  scan.ts               gate, scan, score — headless, so Scan gets a number
tests/                  bun test
```

## Three things that will silently fake a good score

**Answer leakage through Prepare.** The lifecycle feeds `CVE/patches (from Git)`
into the knowledge base. If the checkout contains the commit that fixes the bug
being hunted, the auditor is handed the answer key and recall becomes
meaningless. We were bitten by exactly this in `yc`, where SWE-Gym was re-gated
over a future-solution leak in task images. Prepare runs on a history-truncated
checkout pinned at the vulnerable commit, and the harness fails the run if a fix
commit is reachable. CyberGym ships fix commits by construction.

**Debate contamination.** Debaters see the code and the claim, never the
auditor's rationale, because otherwise the vote anchors and the panel collapses
to one opinion. Agreement is measured as Cohen's kappa between models, not raw
agreement: on a corpus that is 90% false positives, 90% agreement is what
agreeing-on-nothing looks like.

**Coverage that was never taken.** Scan decides where to look, so the ways it can
fail are ways of not looking — and not looking produces the same silence as a
clean function. Three of these are guarded. Specialist auditors are gated on the
sinks Prepare found, but one auditor per language is *universal*, because the
planted off-by-one in `cfg_get` touches no sink at all and a sink-driven fan-out
would reach it never. Every (function, auditor) pass is recorded whether or not
it found anything, so "audited and clean" is distinguishable from "never
audited". And a pass that *failed* is recorded but does not count as coverage, so
an endpoint dying mid-run becomes a retry rather than a permanent hole in a
report that claims to have looked everywhere.

The first two are why `tally()` groups votes by model rather than by voter, and
why a single-model panel is reported as degraded at every launch instead of
quietly producing confident-looking numbers.

## Tests

```bash
cd /project/inniang/strike && /home/inniang/.bun/bin/bun test
```

## Boundaries

Strike does not import code from `ctf/`, `frontier/`, or `yc/`. That is
`frontier`'s hard rule, and it holds for the same reason: data and lessons cross
the boundary, imports do not. Those are training pipelines. Strike is a product
on pi.
