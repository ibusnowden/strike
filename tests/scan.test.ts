import { describe, expect, test } from "bun:test";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { FindingStore } from "../extensions/strike/findings.ts";
import { prepareRepo, type ScanUnit } from "../extensions/strike/prepare/index.ts";
import { AUDITORS, type Auditor } from "../extensions/strike/scan/auditors.ts";
import {
	buildQueue,
	formatScanReport,
	parseScanArgs,
	runScan,
	type ScanReport,
} from "../extensions/strike/scan/index.ts";
import {
	buildScanTools,
	isCleanVerdict,
	looksUnreported,
	runAuditPass,
	type SessionFactory,
	type SessionLike,
} from "../extensions/strike/scan/worker.ts";

const CORPUS = `${import.meta.dir}/../eval/corpus/libcfg/repo`;
const prepared = prepareRepo(CORPUS);
const unitNamed = (name: string): ScanUnit =>
	prepared.units.find((u) => u.name === name)!;

function store(): FindingStore {
	return new FindingStore(join(mkdtempSync(join(tmpdir(), "strike-scan-")), "f.jsonl"));
}

// pi's tool-execute context, faked: strike's tools ignore it, but the
// signature demands one. The opts-level cwd below is the typed one.
const ctx = { cwd: CORPUS } as any;

/**
 * A scripted stand-in for pi's AgentSession.
 *
 * The script gets the tools the pass was given and an `emit` for lifecycle
 * events, so a test can drive exactly the sequence a model would produce —
 * including the ones that matter and are hard to provoke live: a pass that never
 * stops, a pass that reports a line from the wrong function, a pass that
 * describes a bug and records nothing.
 */
type Script = (
	tools: any[],
	emit: (event: any) => void,
	/** The task text, exactly as a model would receive it. */
	task: string,
) => Promise<void>;

function fakeSessions(script: Script): { factory: SessionFactory; specs: any[] } {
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
			async prompt(task: string) {
				const emit = (event: any) => {
					if (aborted) return;
					for (const l of [...listeners]) l(event);
				};
				await script(spec.tools, emit, task);
			},
		};
		return session;
	};
	return { factory, specs };
}

/** Emit a turn, then optionally some assistant text. */
function say(emit: (e: any) => void, text: string): void {
	emit({ type: "turn_start" });
	emit({
		type: "message_update",
		assistantMessageEvent: { type: "text_delta", delta: text },
	});
}

const call = (tool: any, params: any) =>
	tool.execute("call-1", params, undefined, undefined, ctx);

// ---------------------------------------------------------------------------

describe("scan tools", () => {
	const unit = unitNamed("cfg_parse_line");
	const job = { unit, auditor: AUDITORS[0] };
	const tools = (s = store()) =>
		buildScanTools({ prepared, job, store: s, modelId: "test-model" });
	const byName = (name: string, s?: FindingStore) =>
		tools(s).find((t) => t.name === name)!;

	test("the auditor gets exactly four tools and none of them writes", () => {
		const names = tools().map((t) => t.name);
		expect(names).toEqual([
			"strike_source",
			"strike_context",
			"strike_search",
			"strike_finding_add",
		]);
		expect(names).not.toContain("bash");
		expect(names).not.toContain("write");
		expect(names).not.toContain("edit");
	});

	test("strike_source numbers what it returns", async () => {
		const r = await call(byName("strike_source"), {
			file: "src/cfg.c",
			from: 120,
			to: 122,
		});
		expect(r.content[0].text).toContain("120 |");
		expect(r.isError).toBeFalsy();
	});

	test("strike_source refuses to leave the repo, in words not an exception", async () => {
		const r = await call(byName("strike_source"), {
			file: "../../../etc/passwd",
			from: 1,
			to: 5,
		});
		expect(r.isError).toBe(true);
		expect(r.content[0].text).toContain("outside the repo under review");
	});

	test("strike_search reaches the second free", async () => {
		const r = await call(byName("strike_search"), { pattern: "free(cfg->entries)" });
		expect(r.content[0].text).toContain("cfg_close");
	});

	test("a finding is stamped with the unit, not with what the model says", async () => {
		const s = store();
		const r = await call(byName("strike_finding_add", s), {
			title: "unbounded value copy",
			bugClass: "CWE-787",
			line: unit.startLine + 2,
			hypothesis: "vallen is unchecked",
			evidence: ["memcpy(e->value, val, vallen);"],
		});
		expect(r.isError).toBeFalsy();

		const [f] = s.all();
		expect(f.file).toBe(unit.file);
		expect(f.func).toBe("cfg_parse_line");
		expect(f.auditor).toBe("memory");
		expect(f.auditorModel).toBe("test-model");
	});

	test("a line outside the function is refused with the range to use", async () => {
		// The measured baseline failure: correct function, line ~80 off. Accepting
		// it would score as a miss AND a false positive at once.
		const s = store();
		const r = await call(byName("strike_finding_add", s), {
			title: "wrong place",
			bugClass: "CWE-787",
			line: 3,
			hypothesis: "h",
			evidence: [],
		});
		expect(r.isError).toBe(true);
		expect(r.content[0].text).toContain(`${unit.startLine}-${unit.endLine}`);
		expect(s.all()).toEqual([]);
	});

	test("a defect found in another function is filed against THAT function", async () => {
		// Measured on the first full run: auditing cfg_open, the auditor followed
		// the call and found the real overflow in cfg_parse_line. Forcing the
		// location back onto the unit files a correct finding against the wrong
		// function, and the fix would go to the wrong place.
		const s = store();
		const other = unitNamed("cfg_parse_line");
		const r = await call(byName("strike_finding_add", s), {
			title: "unbounded value copy in cfg_parse_line",
			bugClass: "CWE-787",
			func: "cfg_parse_line",
			line: other.startLine + 5,
			hypothesis: "vallen is unchecked",
			evidence: [],
		});
		expect(r.isError).toBeFalsy();

		const [f] = s.all();
		expect(f.func).toBe("cfg_parse_line");
		expect(f.file).toBe(other.file);
		// The confirmation names the location the finding was FILED at, not the
		// unit under review — a message pointing at the wrong file teaches the
		// auditor to distrust the gutter numbers it was told to copy.
		expect(r.content[0].text).toContain(`at ${other.file}:${other.startLine + 5}`);
	});

	test("the named function still bounds the line", async () => {
		// The anti-guessing property survives the cross-function case: the line is
		// checked against the range of whichever function was named.
		const s = store();
		const r = await call(byName("strike_finding_add", s), {
			title: "t",
			bugClass: "CWE-787",
			func: "cfg_get",
			line: unitNamed("cfg_parse_line").startLine,
			hypothesis: "h",
			evidence: [],
		});
		expect(r.isError).toBe(true);
		expect(r.content[0].text).toContain("outside cfg_get");
		expect(s.all()).toEqual([]);
	});

	test("an unknown function name is refused with the real ones listed", async () => {
		const s = store();
		const r = await call(byName("strike_finding_add", s), {
			title: "t",
			bugClass: "CWE-787",
			func: "cfg_parse_lines",
			line: 100,
			hypothesis: "h",
			evidence: [],
		});
		expect(r.isError).toBe(true);
		expect(r.content[0].text).toContain("cfg_parse_line");
		expect(s.all()).toEqual([]);
	});

	test("a clean verdict filed as a finding is refused", async () => {
		// Measured: an auditor filed a CWE-787 titled "no memory-safety defect in
		// cfg_run_hook". That is a false positive with a polite title.
		const s = store();
		const r = await call(byName("strike_finding_add", s), {
			title: "no memory-safety defect in cfg_run_hook",
			bugClass: "CWE-787",
			line: unit.startLine,
			hypothesis: "The copy is bounded and the length is validated.",
			evidence: [],
		});
		expect(r.isError).toBe(true);
		expect(r.content[0].text).toContain("clean verdict");
		expect(s.all()).toEqual([]);
	});

	test("the boundaries of the function are inside it", async () => {
		for (const line of [unit.startLine, unit.endLine]) {
			const s = store();
			const r = await call(byName("strike_finding_add", s), {
				title: "t",
				bugClass: "CWE-787",
				line,
				hypothesis: "h",
				evidence: [],
			});
			expect(r.isError).toBeFalsy();
		}
	});
});

// ---------------------------------------------------------------------------

describe("runAuditPass", () => {
	const job = { unit: unitNamed("cfg_grow"), auditor: AUDITORS[1] };
	const base = (createSession: SessionFactory, s: FindingStore) => ({
		job,
		prepared,
		store: s,
		modelId: "test-model",
		model: {},
		agentDir: "/nonexistent",
		cwd: CORPUS,
		createSession,
	});

	test("records the finding and the coverage event", async () => {
		const s = store();
		const { factory } = fakeSessions(async (tools, emit) => {
			say(emit, "checking the failure path");
			await call(
				tools.find((t) => t.name === "strike_finding_add"),
				{
					title: "double free of cfg->entries",
					bugClass: "CWE-415",
					line: job.unit.startLine + 3,
					hypothesis: "realloc fails, entries is freed and left dangling",
					evidence: ["free(cfg->entries);"],
				},
			);
			say(emit, " done");
		});

		const r = await runAuditPass(base(factory, s));
		expect(r.findings).toBe(1);
		expect(r.error).toBeUndefined();
		expect(r.report).toBe("checking the failure path done");
		expect(s.all()).toHaveLength(1);
		expect(s.scanRecords()).toHaveLength(1);
		expect(s.scanRecords()[0].auditor).toBe("lifetime");
	});

	test("a pass that never stops is cut off at its budget", async () => {
		const s = store();
		const budget = job.auditor.budget;
		let turnsOffered = 0;
		const { factory } = fakeSessions(async (_tools, emit) => {
			for (let i = 0; i < budget + 50; i++) {
				turnsOffered += 1;
				say(emit, ".");
			}
		});

		const r = await runAuditPass(base(factory, s));
		expect(r.truncated).toBe(true);
		expect(r.turns).toBe(budget + 1);
		// abort() stops delivery, so the pass does not keep accruing turns even
		// though the fake model kept talking.
		expect(turnsOffered).toBeGreaterThan(r.turns);
	});

	test("findings made before the cutoff survive it", async () => {
		const s = store();
		const { factory } = fakeSessions(async (tools, emit) => {
			await call(
				tools.find((t) => t.name === "strike_finding_add"),
				{
					title: "early finding",
					bugClass: "CWE-415",
					line: job.unit.startLine,
					hypothesis: "h",
					evidence: [],
				},
			);
			for (let i = 0; i < 100; i++) say(emit, "x");
		});

		const r = await runAuditPass(base(factory, s));
		expect(r.truncated).toBe(true);
		expect(s.all()).toHaveLength(1);
	});

	test("a model-side failure is recorded, not thrown", async () => {
		const s = store();
		const factory: SessionFactory = async () => {
			throw new Error("connect ECONNREFUSED itiger03:8009");
		};

		const r = await runAuditPass(base(factory, s));
		expect(r.error).toContain("ECONNREFUSED");
		expect(r.findings).toBe(0);
		// Recorded, so the report can name it -- but NOT counted as coverage.
		expect(s.scanRecords()).toHaveLength(1);
		expect(s.scannedPairs().size).toBe(0);
	});

	test("prose about a bug with no finding recorded is flagged", async () => {
		const s = store();
		const { factory } = fakeSessions(async (_tools, emit) => {
			say(emit, "This is a clear CWE-415 double free on the failure path.");
		});

		const r = await runAuditPass(base(factory, s));
		expect(r.findings).toBe(0);
		expect(r.unreported).toBe(true);
		expect(s.scanRecords()[0].unreported).toBe(true);
	});

	test("the session is built with the auditor's own system prompt", async () => {
		const { factory, specs } = fakeSessions(async () => {});
		await runAuditPass(base(factory, store()));
		expect(specs[0].systemPrompt).toBe(job.auditor.systemPrompt);
		expect(specs[0].tools.map((t: any) => t.name)).toContain("strike_finding_add");
	});
});

describe("isCleanVerdict", () => {
	test("catches the shapes an auditor actually uses to say 'fine'", () => {
		for (const t of [
			"no memory-safety defect in cfg_run_hook",
			"No vulnerability in cfg_copy_token",
			"cfg_get_limit is not a bug",
			"no issue found",
		]) {
			expect(isCleanVerdict(t, "")).toBe(true);
		}
	});

	test("does not swallow real findings that describe a missing check", () => {
		// The failure that would matter: a genuine finding is refused and the bug
		// is lost. These all say something IS wrong.
		for (const [title, hyp] of [
			["unbounded value copy in cfg_parse_line", "vallen has no bounds check"],
			["off-by-one read in cfg_get", "the loop condition is i <= count"],
			["command injection in cfg_run_hook", "the value is not escaped"],
			["double free of cfg->entries", "entries is not set to NULL after free"],
		]) {
			expect(isCleanVerdict(title, hyp)).toBe(false);
		}
	});
});

describe("looksUnreported", () => {
	test("only fires when nothing was recorded", () => {
		expect(looksUnreported("a clear CWE-787 overflow", 0)).toBe(true);
		expect(looksUnreported("a clear CWE-787 overflow", 1)).toBe(false);
	});

	test("a clean verdict is not flagged", () => {
		expect(looksUnreported("The bound is checked on line 44. No defect.", 0)).toBe(false);
		expect(looksUnreported("", 0)).toBe(false);
	});

	test("clean reasoning that uses bug words is not flagged", () => {
		// The common case by far. A tripwire that fires on every careful clean
		// report is one nobody reads, which costs the signal it exists to give.
		for (const report of [
			"srclen is compared against dstsz on line 41, so the memcpy cannot overflow.",
			"The command is built from a literal, so there is no injection here.",
			"entries is set to NULL after the free, so no double free is possible.",
		]) {
			expect(looksUnreported(report, 0)).toBe(false);
		}
	});

	test("an explicit claim with no finding recorded is flagged", () => {
		expect(looksUnreported("This is a clear vulnerability in the parser.", 0)).toBe(true);
		expect(looksUnreported("vallen is unchecked — CWE-787.", 0)).toBe(true);
	});
});

// ---------------------------------------------------------------------------

describe("buildQueue", () => {
	test("units keep Prepare's priority order", () => {
		const jobs = buildQueue(prepared.units);
		const seen: string[] = [];
		for (const j of jobs) if (!seen.includes(j.unit.key)) seen.push(j.unit.key);
		expect(seen).toEqual(prepared.units.map((u) => u.key));
	});

	test("--limit caps FUNCTIONS, and every auditor still runs on each", () => {
		// Capping jobs instead would always drop the last auditors in registry
		// order -- a coverage hole with a systematic shape.
		const jobs = buildQueue(prepared.units, { limit: 2 });
		const units = [...new Set(jobs.map((j) => j.unit.key))];
		expect(units).toHaveLength(2);
		for (const key of units) {
			const unit = prepared.units.find((u) => u.key === key)!;
			const forUnit = jobs.filter((j) => j.unit.key === key).map((j) => j.auditor.name);
			const expected = AUDITORS.filter(
				(a) => a.langs.includes(unit.lang) && (a.universal || a.sinks.some((s) => unit.sinks.includes(s))),
			).map((a) => a.name);
			expect(forUnit).toEqual(expected);
		}
	});

	test("filters by auditor and by unit", () => {
		const jobs = buildQueue(prepared.units, { auditors: ["injection"] });
		expect(jobs.every((j) => j.auditor.name === "injection")).toBe(true);
		expect(jobs.length).toBeGreaterThan(0);

		const key = unitNamed("cfg_get").key;
		const one = buildQueue(prepared.units, { units: [key] });
		expect(one.every((j) => j.unit.key === key)).toBe(true);
	});

	test("skip removes pairs already done", () => {
		const all = buildQueue(prepared.units);
		const first = all[0];
		const skip = new Set([`${first.unit.key}##${first.auditor.name}`]);
		const rest = buildQueue(prepared.units, { skip });
		expect(rest).toHaveLength(all.length - 1);
		expect(
			rest.some(
				(j) => j.unit.key === first.unit.key && j.auditor.name === first.auditor.name,
			),
		).toBe(false);
	});

	test("a limit of zero produces no work rather than everything", () => {
		expect(buildQueue(prepared.units, { limit: 0 })).toEqual([]);
	});
});

// ---------------------------------------------------------------------------

describe("runScan", () => {
	const base = (s: FindingStore, createSession: SessionFactory) => ({
		prepared,
		store: s,
		modelId: "test-model",
		model: {},
		agentDir: "/nonexistent",
		cwd: CORPUS,
		createSession,
	});

	test("aggregates passes, findings and per-auditor tallies", async () => {
		const s = store();
		const { factory } = fakeSessions(async (tools, emit, task) => {
			say(emit, "looking");
			// Read the function's line range out of the task, exactly as an auditor
			// does. Every job validates the line against its own unit, so a script
			// that guessed a constant would only work for one of them.
			const line = Number(/lines\s+(\d+)-(\d+)/.exec(task)![1]);
			await call(
				tools.find((t) => t.name === "strike_finding_add"),
				{
					title: "something",
					bugClass: "CWE-787",
					line,
					hypothesis: "h",
					evidence: [],
				},
			);
		});

		const r = await runScan({ ...base(s, factory), limit: 3 });
		expect(r.units).toBe(3);
		expect(r.passes).toBe(r.findings);
		expect(r.failures).toEqual([]);
		const tallied = Object.values(r.byAuditor).reduce((a, b) => a + b.passes, 0);
		expect(tallied).toBe(r.passes);
	});

	test("functions counted are the ones actually audited", async () => {
		// A scan whose passes all failed must not report that it covered anything.
		const s = store();
		const dead: SessionFactory = async () => {
			throw new Error("connect ECONNREFUSED");
		};
		const r = await runScan({ ...base(s, dead), limit: 2 });
		expect(r.passes).toBeGreaterThan(0);
		expect(r.units).toBe(0);
	});

	test("one dead pass does not lose the others", async () => {
		const s = store();
		let n = 0;
		const factory: SessionFactory = async (spec) => {
			if (++n === 2) throw new Error("connect ECONNREFUSED");
			return (await fakeSessions(async (_t, emit) => say(emit, "clean")).factory(spec));
		};

		const r = await runScan({ ...base(s, factory), limit: 2 });
		expect(r.failures).toHaveLength(1);
		expect(r.passes).toBeGreaterThan(1);
		expect(formatScanReport(r).join("\n")).toContain("--resume");
	});

	test("resume skips completed pairs and retries failed ones", async () => {
		const s = store();
		let n = 0;
		const flaky: SessionFactory = async (spec) => {
			if (++n === 1) throw new Error("boom");
			return (await fakeSessions(async (_t, emit) => say(emit, "clean")).factory(spec));
		};

		const first = await runScan({ ...base(s, flaky), limit: 1 });
		expect(first.failures).toHaveLength(1);

		const { factory } = fakeSessions(async (_t, emit) => say(emit, "clean"));
		const second = await runScan({ ...base(s, factory), limit: 1, resume: true });

		// Exactly the failed pair is retried; the successful ones are skipped.
		expect(second.passes).toBe(1);
		expect(second.skipped).toBe(first.passes - 1);
		expect(second.failures).toEqual([]);
	});

	test("skipped counts this queue's pairs, not the whole store's history", async () => {
		const s = store();
		const { factory } = fakeSessions(async (_t, emit) => say(emit, "clean"));
		await runScan({ ...base(s, factory) }); // full scan

		// A narrow resume must report what IT skipped, not everything ever done.
		const narrow = await runScan({ ...base(s, factory), limit: 1, resume: true });
		expect(narrow.passes).toBe(0);
		expect(narrow.skipped).toBe(buildQueue(prepared.units, { limit: 1 }).length);
		expect(narrow.skipped).toBeLessThan(s.scannedPairs().size);
	});

	test("concurrency never exceeds the width it was given", async () => {
		const s = store();
		let inFlight = 0;
		let peak = 0;
		const { factory } = fakeSessions(async (_t, emit) => {
			inFlight += 1;
			peak = Math.max(peak, inFlight);
			await new Promise((r) => setTimeout(r, 5));
			say(emit, "ok");
			inFlight -= 1;
		});

		const r = await runScan({ ...base(s, factory), limit: 4, concurrency: 2 });
		expect(peak).toBeLessThanOrEqual(2);
		expect(r.passes).toBeGreaterThan(2);
	});

	test("defaults to one in flight, because the server has one slot", async () => {
		const s = store();
		let peak = 0;
		let inFlight = 0;
		const { factory } = fakeSessions(async (_t, emit) => {
			inFlight += 1;
			peak = Math.max(peak, inFlight);
			await new Promise((r) => setTimeout(r, 1));
			say(emit, "ok");
			inFlight -= 1;
		});

		await runScan({ ...base(s, factory), limit: 3 });
		expect(peak).toBe(1);
	});

	test("an abort stops a pass that is already in flight", async () => {
		const s = store();
		const controller = new AbortController();
		// A pass whose prompt only resolves when the session is aborted: the
		// shape of a pass that would otherwise run forever on a slow slot.
		const factory: SessionFactory = async () => {
			let release: () => void;
			const gate = new Promise<void>((r) => (release = r));
			return {
				subscribe: () => () => {},
				abort: () => release!(),
				prompt: async () => {
					await gate;
				},
			};
		};
		setTimeout(() => controller.abort(), 5);

		const r = await runScan({ ...base(s, factory), limit: 2, signal: controller.signal });
		expect(r.aborted).toBe(true);
		// Exactly the in-flight pass ran, and it was marked cut short rather
		// than hanging the queue until the slot gave up on its own.
		expect(r.passes).toBe(1);
		expect(r.truncated).toBe(1);
		expect(r.passes).toBeLessThan(buildQueue(prepared.units, { limit: 2 }).length);
	});

	test("an abort stops handing out work and keeps what finished", async () => {
		const s = store();
		const controller = new AbortController();
		let started = 0;
		const { factory } = fakeSessions(async (_t, emit) => {
			if (++started === 2) controller.abort();
			say(emit, "ok");
		});

		const r = await runScan({ ...base(s, factory), signal: controller.signal });
		expect(r.aborted).toBe(true);
		expect(r.passes).toBeGreaterThan(0);
		expect(r.passes).toBeLessThan(buildQueue(prepared.units).length);
		expect(formatScanReport(r).join("\n")).toContain("completed passes are kept");
	});

	test("a language with no auditor is named in the report", async () => {
		const s = store();
		const { factory } = fakeSessions(async () => {});
		const onlyC: Auditor[] = AUDITORS.filter((a) => a.name === "dataflow");
		const r = await runScan({ ...base(s, factory), limit: 1, registry: onlyC });
		expect(r.unaudited).toContain("c");
		expect(formatScanReport(r).join("\n")).toContain("not reviewed, not cleared");
	});
});

describe("formatScanReport", () => {
	const empty: ScanReport = {
		passes: 0,
		units: 0,
		findings: 0,
		failures: [],
		truncated: 0,
		unreported: 0,
		skipped: 0,
		unaudited: [],
		byAuditor: {},
		elapsedS: 0,
		aborted: false,
	};

	test("truncated and unreported passes are always surfaced", () => {
		const text = formatScanReport({ ...empty, truncated: 2, unreported: 1 }).join("\n");
		expect(text).toContain("cut short mid-pass");
		expect(text).toContain("NOT cleared");
	});

	test("a clean scan says nothing alarming", () => {
		const text = formatScanReport({ ...empty, passes: 4, units: 2 }).join("\n");
		expect(text).toContain("4 pass(es) over 2 function(s)");
		expect(text).not.toContain("FAILED");
	});
});

// ---------------------------------------------------------------------------

describe("parseScanArgs", () => {
	test("parses the flags", () => {
		const a = parseScanArgs(
			"--limit 5 --auditor memory,lifetime --concurrency 2 --resume --dry-run".split(" "),
		);
		expect(a).toMatchObject({
			limit: 5,
			auditors: ["memory", "lifetime"],
			concurrency: 2,
			resume: true,
			dryRun: true,
		});
		expect(a.unknown).toEqual([]);
	});

	test("no flags is a full scan, not an error", () => {
		expect(parseScanArgs([])).toMatchObject({ resume: false, dryRun: false, unknown: [] });
	});

	test("a typo is reported rather than silently ignored", () => {
		// `--limt 5` that quietly scans the whole repo is a surprising bill on a
		// single-slot server.
		expect(parseScanArgs(["--limt", "5"]).unknown).toEqual([
			"unknown flag --limt",
			"unexpected argument '5'",
		]);
		expect(parseScanArgs(["--auditor", "inection"]).unknown[0]).toContain("inection");
		expect(parseScanArgs(["--limit", "many"]).unknown[0]).toContain("needs a number");
	});
});
