# Strike — MDASH on the pi agent loop

Strike is a multi-model agentic security review system. It takes a repo and
returns **proven** vulnerabilities: not a list of things a model found
suspicious, but findings that survived an adversarial panel, got deduplicated,
and — where the bug class allows — came with an input that actually triggers
them under a sanitizer.

The shape is Microsoft's Codename MDASH lifecycle
([blog](https://www.microsoft.com/en-us/security/blog/2026/05/12/defense-at-ai-speed-microsofts-new-multi-model-agentic-security-system-tops-leading-industry-benchmark/),
88.45% on CyberGym's 1,507 real-world vulnerabilities). Strike reimplements
that lifecycle on the pi agent loop against our local model fleet.

Scope: **defensive**. Strike audits code you own or are authorized to test, and
proves bugs to get them fixed. The Prove stage runs untrusted triggering inputs,
so it runs in a container, always.

## The pipeline

```
whole repo ─┐
GIT         ├──► PREPARE ──► SCAN ──► VALIDATE ──► DEDUP ──► PROVE ──► PATCH GEN ──► PATCH VALIDATION
CI          │    recon      discovery  filter FP   collapse   PoC       AutoFix       correctness
PR commits ─┘                                      dupes                                  │
                                                                                       {audit}
                                                                                       human
```

| Stage | Unit of work | Produces |
|---|---|---|
| **Prepare** | the repo, once | threat model, repo map, call graph, CVE/patch history |
| **Scan** | **per function** | candidate findings: hypothesis + evidence |
| **Validate** | per finding | survive / refuted, with the debate transcript |
| **Dedup** | all findings, globally | equivalence classes (patch-based grouping) |
| **Prove** | per surviving finding | a triggering input, or an honest "not provable" |
| **Patch gen** | per proven finding | suggested fix |
| **Patch validation** | per patch | correctness verdict → human `{audit}` |

## The central object is the finding

leanpi's insight was that a proof agent's central object is the live proof
state, not the file — so the TUI pins a cockpit instead of scrolling a
transcript. Strike inherits the reasoning with a different object: **the
finding**, moving through a state machine.

```
hypothesized ──► contested ──► deduped ──► proven ──► patched ──► validated
      │              │                        │
      └──────────────┴─► refuted              └─► unprovable (kept, ranked lower)
```

Everything worth looking at is finding state, and none of it belongs in a
scrolling conversation. The board is pinned; the transcript is just how we got
there.

## This is what "extend to task" means

pi ships seven tools — `bash`, `read`, `write`, `edit`, `ls`, `find`, `grep` —
and **no task, plan, or subagent tool at all** (verified; see
`docs/pi-source-map.md`). The entire task layer is Strike's to build, and it is
the actual product. Each stage is a task over a work queue; stages fan out to
sub-agents per function or per finding.

The primitive is already there: `createAgentSession()` runs a nested agent
session **in-process**, and its options include a per-session `model`,
`noTools: "all"`, an explicit `tools` allowlist, and `customTools` that close
over parent state. So:

- **role = (model, system prompt, tool allowlist, turn budget, stop condition)**
- recursion is prevented structurally — a child is simply not given the
  delegate tool
- budgets are enforced by counting `turn_start` and calling `session.abort()`;
  nothing in pi does this for you
- auditors get `createReadOnlyTools()`; only the Prove and Patch stages can write

## Model diversity is real here, not simulated

MDASH's false-positive filter is a panel: a SOTA heavy reasoner, a cheap
distilled debater for high-volume passes, and **a second, independent SOTA model
as counterpoint**. That third one is the expensive part of the idea, and it is
the part that matters — two personas of the *same* model are correlated
reasoners, so their "debate" mostly re-derives the same mistakes and filters
nothing.

We can do this honestly, because we already run models of genuinely different
lineage locally:

| Role | Model | Port | Why |
|---|---|---|---|
| Heavy reasoner / auditor | GLM-5.2 754B | 8006 | deepest reasoning we host |
| Independent counterpoint | DeepSeek-V4-Flash | 8009 | different lineage — *the* diversity axis |
| High-volume debater | Qwen3.6-35B-A3B | 8008 | cheap enough for per-function passes |
| Triage / cheap filter | LFM2.5-2.6B | 8010 | pre-filter before anything expensive |

Cluster reality (checked): each big GGUF takes a whole 8-GPU node, and
`bigTiger` currently has 3 idle nodes. A 2–3 model panel is schedulable; a
4-model panel is not, concurrently. The panel is therefore **configuration, not
architecture** — `panel.toml` names which model plays which role, and a missing
model degrades the stage rather than breaking it.

Launcher must re-resolve endpoints at every start: these are SLURM jobs that
land on different nodes each resubmit. Right now `~/.pi/agent/models.json`
points at `itiger02:8009` while the DeepSeek job is on `itiger03` — exactly the
stale-host failure that reads like "inference is down" but isn't.

## Two traps that will silently fake a good score

**1. The Prepare stage can leak the answer.** The diagram feeds
`CVE/patches (from Git)` into the knowledge base. If the checkout contains the
commit that *fixes* the bug you are asking Strike to find, the auditor is being
handed the answer key, and recall numbers become meaningless. We have been bitten
by precisely this before — SWE-Gym was re-gated in `yc` for a future-solution
leak in task images.

So: Prepare runs against a **history-truncated checkout** pinned at the
vulnerable commit, and the eval harness has a leakage gate that fails the run if
a fix commit is reachable. This is not a nice-to-have; without it every number
Strike produces is suspect. CyberGym ships the fix commit by construction, so
this applies the moment we touch it.

**2. Debate contamination.** If the debater sees the auditor's confidence and
rationale, its vote is anchored and the panel collapses toward one opinion.
Debaters get the **code and the claim**, never the auditor's reasoning — the
same blinding rule the `frontier` s2 calibration review needed.

And measure **Cohen's kappa between models, not raw agreement**. On a corpus
that is 90% false positives, two models agreeing 90% of the time is what
agreeing-on-nothing looks like.

## Build order

Eval harness before pipeline — the `frontier` lesson, and it applies harder
here because every stage's value is a recall/precision claim.

| # | Slice | Gate |
|---|---|---|
| 0 | Launcher, extension skeleton, finding store + board | `strike` runs, findings persist across restarts |
| 1 | Eval harness + planted-vuln corpus + **leakage gate** | 21/21-style planted set, 0 FP; leak gate provably fails a poisoned checkout |
| 2 | Prepare: repo map, call graph, threat model | knowledge base built on a real repo, history truncated; `/strike prepare` reports it |
| 3 | Scan: auditor registry, per-function fan-out | finds the planted set |
| 4 | Validate: multi-model panel, kappa-calibrated | FP rate drops; kappa reported, not raw agreement |
| 5 | Dedup: patch-based grouping | duplicate classes collapse without losing distinct bugs |
| 6 | Prove: podman sandbox + sanitizer + PoC | a triggering input reproduces under ASan |
| 7 | Patch gen + validation | patch fixes the bug, breaks no test, human audits |

Slices 0–3 are done. Scan is the first stage to use the task layer described
above, and it is where the abstract knobs became concrete: an auditor is a bug
class plus a checklist, a turn budget, and four read-only tools; a pass is a
nested session whose budget the caller enforces; coverage is an event so a long
run resumes. The measured lesson from building it is that a per-function unit of
work is only sound when the worker can reach outside the function — by call edge
*and* by shared object, since the corpus's planted double free links two
functions that never call each other.

Prove needs a container: `podman` 5.2.2 (rootless, `docker` is an alias to it),
`apptainer` 1.3.4 and `bwrap` are all present.

## Boundaries

Strike is a new project. It does **not** import code from `ctf/`, `frontier/`,
or `yc/` — `frontier`'s hard rule, and it holds for the same reason: data and
lessons cross the boundary, imports do not. Strike is a *product* on pi;
those are training pipelines.
