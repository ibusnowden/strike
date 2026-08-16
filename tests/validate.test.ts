/**
 * tests/validate.test.ts — the Validate stage.
 *
 * The tests are organised around the properties the stage exists to have, not
 * the mechanics: a voter sees the claim and the code and nothing of the
 * claimant (blinding), a finding is never decided on a partial panel (no
 * quorum-free refutation), a vote that was not cast does not exist (vote or
 * nothing), one model gets one vote (independence), and agreement is reported
 * as kappa over the findings both models voted on (calibration).
 *
 * Everything runs on scripted stand-ins for the nested sessions, for the same
 * reason the scan tests do: a panel orchestrator that can only be exercised
 * against a live SLURM node is a panel orchestrator that never gets tested.
 */

import { describe, expect, test } from "bun:test";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { FindingStore, readEvents, type Finding, type Vote } from "../extensions/strike/findings.ts";
import type { Panel, Role } from "../extensions/strike/panel.ts";
import { prepareRepo } from "../extensions/strike/prepare/index.ts";
import type { SessionFactory, SessionLike } from "../extensions/strike/scan/worker.ts";
import {
	buildValidateQueue,
	defaultConcurrency,
	decide,
	applyDecision,
	formatValidateReport,
	panelKappa,
	parseValidateArgs,
	runValidate,
	votersFromPanel,
} from "../extensions/strike/validate/index.ts";
import {
	claimText,
	looksUnvoted,
	resolveSite,
	buildVoterTools,
	voteTask,
	voterSystemPrompt,
	runVoterPass,
} from "../extensions/strike/validate/voter.ts";

const CORPUS = `${import.meta.dir}/../eval/corpus/libcfg/repo`;
const prepared = prepareRepo(CORPUS);
// pi's tool-execute context, faked: strike's voter tools ignore it, but the
// signature demands one. The opts-level cwd below is the typed one.
const ctx = { cwd: CORPUS } as any;

function store(): FindingStore {
	return new FindingStore(join(mkdtempSync(join(tmpdir(), "strike-val-")), "f.jsonl"));
}

/**
 * A finding stamped the way Scan stamps them: real function, real line, and a
 * DISTINCTIVE auditor and model name so the blinding assertions can prove the
 * claimant's identity never reaches a voter.
 */
function addFinding(s: FindingStore, opts: Partial<Parameters<FindingStore["add"]>[0]> = {}): Finding {
	const id = s.add({
		title: opts.title ?? "off-by-one out-of-bounds read in cfg_get",
		bugClass: opts.bugClass ?? "CWE-125",
		file: opts.file ?? "src/cfg.c",
		line: opts.line ?? 122,
		func: opts.func !== undefined ? opts.func : "cfg_get",
		hypothesis:
			opts.hypothesis ??
			"the loop condition is i <= cfg->count, reading one entry past the end",
		evidence: opts.evidence ?? ["for (i = 0; i <= cfg->count; i++)"],
		auditor: "lifetime-auditor-x",
		auditorModel: "auditor-model-xyz",
	});
	return s.get(id)!;
}

const call = (tool: any, params: any) =>
	tool.execute("call-1", params, undefined, undefined, ctx);

// ---------------------------------------------------------------------------
// Blinding: what a voter may see
// ---------------------------------------------------------------------------

describe("blinding", () => {
	const s = store();
	const f = addFinding(s);
	const site = resolveSite(prepared, f);

	test("the claim text is built from the claim's own fields only", () => {
		const text = claimText(f);
		expect(text).toContain(f.title);
		expect(text).toContain(f.hypothesis);
		expect(text).toContain("src/cfg.c:122");
		// The claimant's identity is not part of the claim.
		expect(text).not.toContain("lifetime-auditor-x");
		expect(text).not.toContain("auditor-model-xyz");
	});

	test("the voter task carries the claim and the code, and never the claimant", () => {
		const task = voteTask(site, f);
		expect(task).toContain(f.hypothesis);
		expect(task).toContain("122 |"); // numbered source
		expect(task).not.toContain("lifetime-auditor-x");
		expect(task).not.toContain("auditor-model-xyz");
	});

	test("voter system prompts name the role's charter, not the claim", () => {
		expect(voterSystemPrompt("counterpoint")).toContain("counterpoint");
		expect(voterSystemPrompt("debater")).toContain("impartial adjudicator");
		expect(voterSystemPrompt("counterpoint")).not.toContain(f.title);
	});
});

// ---------------------------------------------------------------------------
// Site resolution
// ---------------------------------------------------------------------------

describe("site resolution", () => {
	const s = store();

	test("an indexed finding resolves to its function's exact range", () => {
		const f = addFinding(s);
		const site = resolveSite(prepared, f);
		expect(site.indexed).toBe(true);
		const unit = prepared.units.find((u) => u.name === "cfg_get")!;
		expect(site.startLine).toBe(unit.startLine);
		expect(site.endLine).toBe(unit.endLine);
		expect(site.view).toContain(unit.signature);
	});

	test("a finding on an unindexed function falls back to a line window", () => {
		const f = addFinding(s, { func: "a_function_not_in_the_index" });
		const site = resolveSite(prepared, f);
		expect(site.indexed).toBe(false);
		expect(site.startLine).toBe(Math.max(1, f.line - 40));
		expect(site.view).toContain(`${f.line} |`);
	});

	test("a finding on a missing file says so in the view, so the voter can abstain", () => {
		const f = addFinding(s, { file: "src/does-not-exist.c", func: "", line: 10 });
		const site = resolveSite(prepared, f);
		expect(site.indexed).toBe(false);
		expect(site.view).toContain("cannot read src/does-not-exist.c");
	});
});

// ---------------------------------------------------------------------------
// The voter's tools
// ---------------------------------------------------------------------------

describe("voter tools", () => {
	const voter = { role: "counterpoint" as Role, modelId: "model-a", model: { id: "a" } };
	function makeTools() {
		const s = store();
		const f = addFinding(s);
		const site = resolveSite(prepared, f);
		const tools = buildVoterTools({ prepared, finding: f, site, voter, store: s });
		return { s, f, tools };
	}
	const byName = (tools: any[], name: string) => tools.find((t) => t.name === name)!;

	test("the voter gets exactly four tools and none of them writes", () => {
		const { tools } = makeTools();
		expect(tools.map((t) => t.name)).toEqual([
			"strike_source",
			"strike_context",
			"strike_search",
			"strike_vote",
		]);
	});

	test("a vote is stamped with the voter's role and model, not the model's word", async () => {
		const { s, tools } = makeTools();
		const r = await call(byName(tools, "strike_vote"), {
			verdict: "refute",
			rationale: "line 121 checks i < cfg->count before the read; the claim misreads it",
		});
		expect(r.isError).toBeFalsy();
		const [vote] = s.all()[0].votes;
		expect(vote.voter).toBe("counterpoint");
		expect(vote.model).toBe("model-a");
		expect(vote.verdict).toBe("refute");
	});

	test("a second vote from the same voter is a no-op", async () => {
		const { s, tools } = makeTools();
		await call(byName(tools, "strike_vote"), {
			verdict: "refute",
			rationale: "line 121 checks i < cfg->count before the read; the claim misreads it",
		});
		const r = await call(byName(tools, "strike_vote"), {
			verdict: "affirm",
			rationale: "actually no check exists, the read is unbounded",
		});
		expect(r.content[0].text).toContain("already cast");
		expect(s.all()[0].votes).toHaveLength(1);
	});

	test("an empty verdict or a rationale without a line is not a vote", async () => {
		const { s, tools } = makeTools();
		const r1 = await call(byName(tools, "strike_vote"), { verdict: "sure", rationale: "x".repeat(20) });
		expect(r1.isError).toBe(true);
		const r2 = await call(byName(tools, "strike_vote"), { verdict: "affirm", rationale: "yes" });
		expect(r2.isError).toBe(true);
		expect(r2.content[0].text).toContain("too short");
		expect(s.all()[0].votes).toHaveLength(0);
	});
});

// ---------------------------------------------------------------------------
// Vote or nothing
// ---------------------------------------------------------------------------

describe("vote or nothing", () => {
	test("prose that argues a verdict without calling the tool is flagged", () => {
		expect(looksUnvoted("I will refute this claim: the check exists.", false)).toBe(true);
		expect(looksUnvoted("I will refute this claim: the check exists.", true)).toBe(false);
		expect(looksUnvoted("I looked at the copy and found nothing wrong.", false)).toBe(false);
	});
});

// ---------------------------------------------------------------------------
// The decision rule
// ---------------------------------------------------------------------------

describe("decide", () => {
	const v = (model: string, verdict: Vote["verdict"], voter = model): Vote => ({
		voter,
		model,
		verdict,
		rationale: "r",
	});

	test("affirm outvoting refute survives", () => {
		const d = decide([v("a", "affirm"), v("b", "refute"), v("c", "affirm")], ["a", "b", "c"]);
		expect(d.outcome).toBe("survived");
	});

	test("refute outvoting affirm refutes", () => {
		const d = decide([v("a", "refute"), v("b", "refute"), v("c", "affirm")], ["a", "b", "c"]);
		expect(d.outcome).toBe("refuted");
	});

	test("a tie is split, not decided by a coin", () => {
		const d = decide([v("a", "affirm"), v("b", "refute")], ["a", "b"]);
		expect(d.outcome).toBe("split");
	});

	test("a complete panel where nobody could decide is abstained, not decided", () => {
		const d = decide([v("a", "abstain"), v("b", "abstain")], ["a", "b"]);
		expect(d.outcome).toBe("abstained");
	});

	test("a missing model means the finding cannot be decided at all", () => {
		const d = decide([v("a", "refute")], ["a", "b"]);
		expect(d.outcome).toBe("incomplete");
		if (d.outcome === "incomplete") expect(d.missing).toEqual(["b"]);
	});

	test("two personas of one model are one vote; a re-vote supersedes the old one", () => {
		// Model a voted affirm, then refute (a re-vote): its latest verdict is
		// the one counted, so the merge cannot veto it into an abstain.
		const d = decide([v("a", "affirm"), v("a", "refute"), v("b", "abstain")], ["a", "b"]);
		expect(d.outcome).toBe("refuted");
		expect(d.affirm).toBe(0);
		expect(d.refute).toBe(1);
		expect(d.abstain).toBe(1);
	});
});

describe("applyDecision", () => {
	test("survived and refuted are state changes with the count on the record", () => {
		const s = store();
		const f = addFinding(s);
		applyDecision(s, f, decide([v2("a", "affirm"), v2("b", "affirm")], ["a", "b"]));
		expect(s.get(f.id)!.state).toBe("survived");
		const sc = readEvents(s.path).find(
			(e) => e.type === "state_changed" && e.id === f.id && e.to === "survived",
		);
		expect(sc && sc.type === "state_changed" ? sc.reason : "").toContain("2 affirm");

		const s2 = store();
		const f2 = addFinding(s2);
		s2.setState(f2.id, "contested", "panel started");
		applyDecision(
			s2,
			f2,
			decide([v2("a", "refute"), v2("b", "refute")], ["a", "b"]),
		);
		expect(s2.get(f2.id)!.state).toBe("refuted");
	});

	test("a split panel leaves the finding contested, with the split noted", () => {
		const s = store();
		const f = addFinding(s);
		s.setState(f.id, "contested", "panel started");
		applyDecision(
			s,
			f,
			decide([v2("a", "affirm"), v2("b", "refute")], ["a", "b"]),
		);
		expect(s.get(f.id)!.state).toBe("contested");
		expect(s.get(f.id)!.notes.join(" ")).toContain("split");
	});

	test("an incomplete panel changes nothing", () => {
		const s = store();
		const f = addFinding(s);
		s.setState(f.id, "contested", "panel started");
		applyDecision(s, f, decide([v2("a", "refute")], ["a", "b"]));
		expect(s.get(f.id)!.state).toBe("contested");
		expect(s.get(f.id)!.notes).toHaveLength(0);
	});
});

function v2(model: string, verdict: Vote["verdict"], voter = model): Vote {
	return { voter, model, verdict, rationale: "r" };
}

// ---------------------------------------------------------------------------
// Kappa over the panel record
// ---------------------------------------------------------------------------

describe("panelKappa", () => {
	test("kappa is computed over the findings both models voted on, with its n", () => {
		const s = store();
		// a: a a r r, b: a a a r  ->  po = 3/4, pe = 1/2, kappa = 1/2
		const perFinding: Array<[Vote["verdict"], Vote["verdict"]]> = [
			["affirm", "affirm"],
			["affirm", "affirm"],
			["refute", "affirm"],
			["refute", "refute"],
		];
		perFinding.forEach(([va, vb], i) => {
			const f = addFinding(s, {
				func: i % 2 === 0 ? "cfg_get" : "cfg_log",
				file: i % 2 === 0 ? "src/cfg.c" : "src/util.c",
				line: i % 2 === 0 ? 122 : 26,
				title: `finding ${i}`,
				hypothesis: `distinct claim ${i}, so the ids do not collide`,
			});
			s.vote(f.id, { voter: "a", model: "a", verdict: va, rationale: "r" });
			s.vote(f.id, { voter: "b", model: "b", verdict: vb, rationale: "r" });
		});
		const pairs = panelKappa(s, ["a", "b"]);
		expect(pairs).toHaveLength(1);
		expect(pairs[0].n).toBe(4);
		expect(pairs[0].kappa).toBeCloseTo(0.5, 5);
	});

	test("a model that voted on nothing gives no pair and no number", () => {
		const s = store();
		const f = addFinding(s);
		s.vote(f.id, { voter: "a", model: "a", verdict: "affirm", rationale: "r" });
		expect(panelKappa(s, ["a", "b"])).toEqual([]);
	});

	test("two models that agree on everything carry no signal: kappa is 0, not 1", () => {
		const s = store();
		for (let i = 0; i < 3; i++) {
			const f = addFinding(s, {
				title: `f${i}`,
				func: i % 2 ? "cfg_log" : "cfg_get",
				file: i % 2 ? "src/util.c" : "src/cfg.c",
				line: i % 2 ? 26 : 122,
				hypothesis: `distinct claim ${i}, so the ids do not collide`,
			});
			s.vote(f.id, { voter: "a", model: "a", verdict: "affirm", rationale: "r" });
			s.vote(f.id, { voter: "b", model: "b", verdict: "affirm", rationale: "r" });
		}
		const [pair] = panelKappa(s, ["a", "b"]);
		expect(pair.kappa).toBe(0);
		expect(pair.n).toBe(3);
	});
});

// ---------------------------------------------------------------------------
// The panel composition
// ---------------------------------------------------------------------------

describe("votersFromPanel", () => {
	function stubPanel(assign: Partial<Record<Role, string>>, unresolved: Role[] = []): Panel {
		return {
			file: { panel: assign, endpoints: [], warnings: [] },
			model: (role: Role) => (unresolved.includes(role) ? undefined : { id: assign[role] }),
			slots: () => 1,
			assignments: assign as Record<string, string>,
			warnings: [],
			degraded: false,
		} as unknown as Panel;
	}

	test("a model holding two panel roles still gets one vote", () => {
		const voters = votersFromPanel(stubPanel({ counterpoint: "qwen3.8", debater: "qwen3.8" }));
		expect(voters).toHaveLength(1);
		expect(voters[0].role).toBe("counterpoint");
		expect(voters[0].modelId).toBe("qwen3.8");
	});

	test("the auditor's model never votes, whatever role's hat it holds", () => {
		// A debater backed by the auditor's model would be the claimant voting
		// on its own claim; with the counterpoint abstaining, the finding would
		// survive on a self-affirm.
		const voters = votersFromPanel(
			stubPanel({ auditor: "glm-5.2", counterpoint: "qwen3.8", debater: "glm-5.2" }),
		);
		expect(voters.map((v) => v.modelId)).toEqual(["qwen3.8"]);
	});

	test("two distinct models vote; an unresolvable role degrades the panel, not the run", () => {
		const p1 = stubPanel({ counterpoint: "a", debater: "b" });
		expect(votersFromPanel(p1).map((v) => v.modelId)).toEqual(["a", "b"]);
		const p2 = stubPanel({ debater: "b" }, ["debater"]);
		expect(votersFromPanel(p2)).toEqual([]);
		const p3 = stubPanel({ counterpoint: "a", debater: "b" }, ["debater"]);
		expect(votersFromPanel(p3).map((v) => v.modelId)).toEqual(["a"]);
	});

	test("concurrency is the sum of the voters' server slots", () => {
		const p = stubPanel({ counterpoint: "a", debater: "b" });
		expect(defaultConcurrency(p, votersFromPanel(p))).toBe(2);
	});
});

// ---------------------------------------------------------------------------
// The queue
// ---------------------------------------------------------------------------

describe("buildValidateQueue", () => {
	const voters = [
		{ role: "counterpoint" as Role, modelId: "a", model: { id: "a" } },
		{ role: "debater" as Role, modelId: "b", model: { id: "b" } },
	];

	function twoFindings(s: FindingStore): Finding[] {
		const f1 = addFinding(s, { title: "one" });
		const f2 = addFinding(s, { title: "two", func: "cfg_log", file: "src/util.c", line: 26, bugClass: "CWE-134" });
		return [f1, f2];
	}

	test("a model that has voted is not asked again", () => {
		const s = store();
		const [f1] = twoFindings(s);
		s.vote(f1.id, { voter: "a", model: "a", verdict: "affirm", rationale: "r" });
		const jobs = buildValidateQueue(s, voters);
		expect(jobs).toHaveLength(3);
		expect(jobs.some((j) => j.finding.id === f1.id && j.voter.modelId === "a")).toBe(false);
	});

	test("redo re-asks everyone, because re-asking is a decision, not a convenience", () => {
		const s = store();
		const [f1] = twoFindings(s);
		s.vote(f1.id, { voter: "a", model: "a", verdict: "affirm", rationale: "r" });
		expect(buildValidateQueue(s, voters, { redo: true })).toHaveLength(4);
	});

	test("a decided finding is not in the queue at all", () => {
		const s = store();
		const [f1] = twoFindings(s);
		s.setState(f1.id, "survived", "panel: survived");
		expect(buildValidateQueue(s, voters)).toHaveLength(2);
	});

	test("limit caps findings, board order first", () => {
		const s = store();
		twoFindings(s);
		expect(buildValidateQueue(s, voters, { limit: 1 })).toHaveLength(2);
	});
});

// ---------------------------------------------------------------------------
// The run
// ---------------------------------------------------------------------------

interface Behavior {
	verdict?: "affirm" | "refute" | "abstain";
	rationale?: string;
	/** Prose the model produces. */
	text?: string;
	/** The session dies without voting. */
	fail?: string;
	/** Assistant turns the session takes. */
	turns?: number;
}

function fakePanel(behaviors: Record<string, Behavior>): {
	factory: SessionFactory;
	specs: any[];
} {
	const specs: any[] = [];
	const factory: SessionFactory = async (spec) => {
		specs.push(spec);
		const listeners: Array<(e: any) => void> = [];
		let aborted = false;
		const session: SessionLike = {
			subscribe(listener) {
				listeners.push(listener);
				return () => listeners.splice(listeners.indexOf(listener), 1);
			},
			abort() {
				aborted = true;
			},
			async prompt(_task: string) {
				const emit = (e: any) => {
					if (!aborted) for (const l of [...listeners]) l(e);
				};
				const b = behaviors[(spec.model as any).id];
				if (b.fail) throw new Error(b.fail);
				const turns = b.turns ?? 2;
				for (let t = 0; t < turns; t++) {
					emit({ type: "turn_start" });
					if (t === 0 && b.verdict) {
						const tool = spec.tools.find((x: any) => x.name === "strike_vote");
						await tool.execute(
							"c",
							{
								verdict: b.verdict,
								rationale:
									b.rationale ??
									"line 121 bounds the read before it happens, so the claim is wrong",
							},
							undefined,
							undefined,
							ctx,
						);
					}
					if (b.text && t === turns - 1) {
						emit({
							type: "message_update",
							assistantMessageEvent: { type: "text_delta", delta: b.text },
						});
					}
				}
			},
		};
		return session;
	};
	return { factory, specs };
}

function runOpts(store: FindingStore, factory: SessionFactory, over: Partial<Parameters<typeof runValidate>[0]> = {}) {
	return {
		prepared,
		store,
		voters: [
			{ role: "counterpoint" as Role, modelId: "a", model: { id: "a" } },
			{ role: "debater" as Role, modelId: "b", model: { id: "b" } },
		],
		agentDir: tmpdir(),
		cwd: CORPUS,
		createSession: factory,
		degraded: false,
		...over,
	};
}

describe("runValidate", () => {
	test("a complete panel that affirms moves the finding to survived, with the votes on file", async () => {
		const s = store();
		addFinding(s, { title: "one" });
		const { factory } = fakePanel({
			a: { verdict: "affirm" },
			b: { verdict: "affirm" },
		});
		const r = await runValidate(runOpts(s, factory, {}));
		expect(r.survived).toHaveLength(1);
		expect(r.votes).toBe(2);
		const f = s.all()[0];
		expect(f.state).toBe("survived");
		expect(f.votes.map((v) => v.model).sort()).toEqual(["a", "b"]);
	});

	test("a complete panel that refutes refutes, and the finding is kept", async () => {
		const s = store();
		addFinding(s, { title: "one" });
		const { factory } = fakePanel({
			a: { verdict: "refute" },
			b: { verdict: "refute" },
		});
		const r = await runValidate(runOpts(s, factory, {}));
		expect(r.refuted).toHaveLength(1);
		expect(s.get(r.refuted[0])!.state).toBe("refuted");
	});

	test("a voter whose endpoint died is never counted as a vote against", async () => {
		const s = store();
		addFinding(s, { title: "one" });
		const { factory } = fakePanel({
			a: { verdict: "refute" },
			b: { fail: "ECONNREFUSED" },
		});
		const r = await runValidate(runOpts(s, factory, {}));
		// One refute and one silence is NOT a refutation: the panel is not complete.
		expect(r.refuted).toHaveLength(0);
		expect(r.failures).toHaveLength(1);
		expect(r.failures[0].model).toBe("b");
		expect(s.all()[0].state).toBe("contested");
	});

	test("a retried run completes the panel and then decides", async () => {
		const s = store();
		addFinding(s, { title: "one" });
		const first = fakePanel({ a: { verdict: "refute" }, b: { fail: "ECONNREFUSED" } });
		await runValidate(runOpts(s, first.factory, {}));
		expect(s.all()[0].state).toBe("contested");

		// Resume: model a has voted, only b is re-asked.
		const second = fakePanel({ b: { verdict: "refute" } });
		const r2 = await runValidate(runOpts(s, second.factory, {}));
		expect(r2.passes).toBe(1);
		expect(r2.refuted).toHaveLength(1);
		expect(s.all()[0].state).toBe("refuted");
	});

	test("a voter that argued a verdict in prose but cast none is flagged, not counted", async () => {
		const s = store();
		addFinding(s, { title: "one" });
		const { factory } = fakePanel({
			a: { verdict: "affirm" },
			b: { text: "I refute this claim: the bound is checked at line 121." },
		});
		const r = await runValidate(runOpts(s, factory, {}));
		expect(r.unvoted).toHaveLength(1);
		expect(r.unvoted[0].model).toBe("b");
		expect(r.votes).toBe(1);
		// No decision: the panel is not complete.
		expect(s.all()[0].state).toBe("contested");
		expect(r.unresolved).toHaveLength(1);
	});

	test("a tie leaves the finding contested and names it as unresolved", async () => {
		const s = store();
		addFinding(s, { title: "one" });
		const { factory } = fakePanel({
			a: { verdict: "affirm" },
			b: { verdict: "refute" },
		});
		const r = await runValidate(runOpts(s, factory, {}));
		expect(r.unresolved).toHaveLength(1);
		expect(s.all()[0].state).toBe("contested");
		expect(s.all()[0].notes.join(" ")).toContain("split");
	});

	test("a vote cast before the budget cut still counts", async () => {
		const s = store();
		addFinding(s, { title: "one" });
		const { factory } = fakePanel({
			a: { verdict: "affirm" },
			b: { verdict: "affirm", turns: 9 },
		});
		const r = await runValidate(runOpts(s, factory, {}));
		expect(r.votes).toBe(2);
		expect(r.truncated).toBe(1);
		expect(s.all()[0].state).toBe("survived");
	});

	test("a fully voted board is skipped, not re-asked", async () => {
		const s = store();
		addFinding(s, { title: "one" });
		// A split panel is the case that matters: the votes are complete, so a
		// plain re-run must not re-ask either model -- only --redo may.
		const first = fakePanel({ a: { verdict: "affirm" }, b: { verdict: "refute" } });
		await runValidate(runOpts(s, first.factory, {}));
		expect(s.all()[0].state).toBe("contested");
		const second = fakePanel({ a: { verdict: "affirm" }, b: { verdict: "affirm" } });
		const r = await runValidate(runOpts(s, second.factory, {}));
		expect(r.passes).toBe(0);
		expect(r.skipped).toBe(1);
	});

	test("redo is a fresh panel: a unanimous re-vote is not vetoed by the split it replaces", async () => {
		const s = store();
		addFinding(s, { title: "one" });
		const first = fakePanel({ a: { verdict: "affirm" }, b: { verdict: "refute" } });
		await runValidate(runOpts(s, first.factory, {}));
		expect(s.all()[0].state).toBe("contested");

		// Both models re-vote affirm: the second panel is unanimous, so it must
		// be decided as two affirms, not as one affirm and one self-cancelled
		// abstain merged in with the history the redo exists to replace.
		const second = fakePanel({ a: { verdict: "affirm" }, b: { verdict: "affirm" } });
		const r = await runValidate(runOpts(s, second.factory, { redo: true }));
		expect(r.passes).toBe(2);
		expect(r.votes).toBe(2);
		expect(r.survived).toHaveLength(1);
		expect(s.all()[0].state).toBe("survived");
		// Both panels stay on the record; the decision note names the clean tally.
		expect(s.all()[0].votes).toHaveLength(4);
		const reason = readEvents(s.path)
			.filter((e) => e.type === "state_changed")
			.at(-1) as { reason?: string };
		expect(reason?.reason).toContain("2 affirm");
		expect(reason?.reason).toContain("0 refute");
	});

	test("redo can resolve a split into refuted, on the re-votes alone", async () => {
		const s = store();
		addFinding(s, { title: "one" });
		const first = fakePanel({ a: { verdict: "affirm" }, b: { verdict: "refute" } });
		await runValidate(runOpts(s, first.factory, {}));
		expect(s.all()[0].state).toBe("contested");

		const second = fakePanel({ a: { verdict: "refute" }, b: { verdict: "refute" } });
		const r = await runValidate(runOpts(s, second.factory, { redo: true }));
		expect(r.refuted).toHaveLength(1);
		expect(s.all()[0].state).toBe("refuted");
		// The refutation must rest on the second panel, not on model b's first
		// refute surviving the merge: both models' latest votes are refute.
		const f = s.all()[0];
		for (const m of ["a", "b"]) {
			expect(f.votes.findLast((v) => v.model === m)?.verdict).toBe("refute");
		}
	});

	test("a single-model panel runs, is reported degraded, and reports no kappa", async () => {
		const s = store();
		addFinding(s, { title: "one" });
		const { factory } = fakePanel({ a: { verdict: "affirm" } });
		const r = await runValidate(
			runOpts(s, factory, {
				voters: [{ role: "counterpoint" as Role, modelId: "a", model: { id: "a" } }],
				degraded: true,
			}),
		);
		expect(r.degraded).toBe(true);
		expect(r.kappa).toEqual([]);
		expect(s.all()[0].state).toBe("survived");
	});

	test("the report states the degraded caveat before any number", () => {
		const lines = formatValidateReport({
			reviews: 1,
			passes: 1,
			votes: 1,
			truncated: 0,
			skipped: 0,
			survived: ["x"],
			refuted: [],
			unresolved: [],
			failures: [],
			unvoted: [],
			kappa: [],
			degraded: true,
			elapsedS: 1,
			aborted: false,
		});
		expect(lines[0]).toContain("DEGRADED PANEL");
	});
});

// ---------------------------------------------------------------------------
// One pass, end to end, on a scripted session
// ---------------------------------------------------------------------------

describe("runVoterPass", () => {
	test("a passing voter reads the claim, votes, and the record has its verdict", async () => {
		const s = store();
		const f = addFinding(s);
		const { factory } = fakePanel({
			a: { verdict: "refute", rationale: "line 121 checks the bound; the claim is wrong" },
		});
		const r = await runVoterPass({
			finding: f,
			voter: { role: "counterpoint", modelId: "a", model: { id: "a" } },
			site: resolveSite(prepared, f),
			prepared,
			store: s,
			agentDir: tmpdir(),
			cwd: CORPUS,
			createSession: factory,
		});
		expect(r.verdict).toBe("refute");
		expect(r.error).toBeUndefined();
		const [vote] = s.get(f.id)!.votes;
		expect(vote.voter).toBe("counterpoint");
		expect(vote.model).toBe("a");
	});

	test("a dead endpoint is a recorded failure, never a throw", async () => {
		const s = store();
		const f = addFinding(s);
		const { factory } = fakePanel({ a: { fail: "ECONNREFUSED" } });
		const r = await runVoterPass({
			finding: f,
			voter: { role: "debater", modelId: "a", model: { id: "a" } },
			site: resolveSite(prepared, f),
			prepared,
			store: s,
			agentDir: tmpdir(),
			cwd: CORPUS,
			createSession: factory,
		});
		expect(r.error).toContain("ECONNREFUSED");
		expect(r.verdict).toBeUndefined();
		expect(s.get(f.id)!.votes).toHaveLength(0);
	});
});

// ---------------------------------------------------------------------------
// Arguments
// ---------------------------------------------------------------------------

describe("parseValidateArgs", () => {
	test("the flags parse", () => {
		const a = parseValidateArgs(["--limit", "3", "--concurrency", "2", "--redo", "--dry-run"]);
		expect(a).toEqual({ limit: 3, concurrency: 2, redo: true, dryRun: true, unknown: [] });
	});

	test("unknown flags are reported, not ignored", () => {
		const a = parseValidateArgs(["--red0"]);
		expect(a.unknown).toContain("unknown flag --red0");
	});

	test("there is no --resume: resume is the default and re-asking is --redo", () => {
		const a = parseValidateArgs(["--resume"]);
		expect(a.unknown).toContain("unknown flag --resume");
	});
});
