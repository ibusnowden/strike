# Strike

Multi-model agentic security review, on the pi agent loop.

Strike takes a repo and returns **proven** vulnerabilities — not a list of
things a model found suspicious, but findings that survived an adversarial
panel of different models, got deduplicated, and (where the bug class allows)
come with an input that actually triggers them under a sanitizer.

The shape is Microsoft's Codename MDASH lifecycle
(`docs/mdash-lifecycle.png`), reimplemented against our local model fleet.
See [ARCHITECTURE.md](ARCHITECTURE.md).

```
PREPARE ──► SCAN ──► VALIDATE ──► DEDUP ──► PROVE ──► PATCH GEN ──► PATCH VALIDATION
 recon    discovery  filter FP    collapse   PoC       AutoFix        correctness
                                                                          │
                                                                       {audit}
```

Scope: **defensive**. Strike audits code you own or are authorized to test.
The Prove stage executes untrusted triggering inputs, so it runs in a container.

## Run it

```bash
/project/inniang/strike/bin/strike           # in the repo you want reviewed
```

Strike is not a fork of pi. It runs the installed pi with
`PI_CODING_AGENT_DIR=~/.strike/agent`, so it gets its own extensions, sessions,
settings and models while `~/.pi/agent` is never touched — and upgrading pi
upgrades Strike for free.

Every launch re-resolves the model panel against endpoints that are **actually
live** (SLURM job running *and* the endpoint answering). The `current-*.env`
files are not cleaned up when a job ends, so a host recorded there can point at
a machine that has been serving nothing for days.

## Status — slice 0 of 8 (the spine)

| | Slice | State |
|---|---|---|
| 0 | Launcher, finding store, board, panel resolution | **done**, 37 tests |
| 1 | Eval harness + planted-vuln corpus + leakage gate | **done**, 90 tests |
| 2 | Prepare — repo map, call graph, threat model | |
| 3 | Scan — auditor registry, per-function fan-out | |
| 4 | Validate — multi-model panel, kappa-calibrated | |
| 5 | Dedup — patch-based grouping | |
| 6 | Prove — podman sandbox, sanitizer, PoC | |
| 7 | Patch gen + validation | |

### Baseline

One single-model audit pass over the `libcfg` corpus, no pipeline, no panel
(DeepSeek-V4-Flash alone):

```
recall     50.0%  (3/6 planted found)
precision  100.0%  (3/3 reported were real)
class acc  100.0%  (of found bugs, correct CWE)
```

Missed: the double-free on the realloc failure path, the integer overflow in
`cfg_alloc_array`, and the command injection in `cfg_run_hook`. That is the
number the Scan and Validate stages exist to move.

```bash
bun eval/run.ts libcfg --check-only                    # gate only
bun eval/run.ts libcfg --findings ~/.strike/runs/<id>/findings.jsonl
```

## Layout

```
bin/strike            launcher: config dir, extension symlink, panel wiring
bin/wire_panel.py     resolve roles against LIVE endpoints → models.json + panel.json
extensions/strike/
  index.ts            pi extension: run lifecycle, board, tools, /strike
  findings.ts         the central object — append-only event log + fold
  board.ts            pinned board (pure; no terminal needed to test)
  panel.ts            role → model resolution
docs/pi-source-map.md what pi actually provides, read out of the installed tree
tests/                bun test
```

## Two things that will silently fake a good score

**Answer leakage through Prepare.** The lifecycle feeds `CVE/patches (from Git)`
into the knowledge base. If the checkout contains the commit that *fixes* the
bug being hunted, the auditor is handed the answer key and recall becomes
meaningless. We were bitten by exactly this in `yc` — SWE-Gym was re-gated over
a future-solution leak in task images. Prepare runs on a history-truncated
checkout pinned at the vulnerable commit, and slice 1's harness fails the run if
a fix commit is reachable. CyberGym ships fix commits by construction.

**Debate contamination.** Debaters see the code and the claim, never the
auditor's rationale — otherwise the vote anchors and the panel collapses to one
opinion. And agreement is measured as Cohen's kappa between *models*, not raw
agreement: on a corpus that is 90% false positives, 90% agreement is what
agreeing-on-nothing looks like.

Both are why `tally()` groups votes by model rather than by voter, and why a
single-model panel is reported as **degraded** at every launch instead of
quietly producing confident-looking numbers.

## Tests

```bash
cd /project/inniang/strike && /home/inniang/.bun/bin/bun test
```

## Boundaries

Strike does not import code from `ctf/`, `frontier/`, or `yc/` — `frontier`'s
hard rule, for the same reason: data and lessons cross the boundary, imports do
not. Those are training pipelines; Strike is a product on pi.
