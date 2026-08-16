/**
 * Strike — multi-model agentic security review on the pi agent loop.
 *
 * Slice 0: the spine. A run, a persistent finding store, the pinned board, and
 * the panel resolution that every later stage depends on. The pipeline stages
 * (Prepare / Scan / Validate / Dedup / Prove / Patch) land on top of this.
 *
 * Loaded through Strike's own config dir, so pi itself never sees these tools.
 * See ARCHITECTURE.md for the lifecycle this implements.
 */

import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

import type {
	ExtensionAPI,
	ExtensionContext,
} from "@earendil-works/pi-coding-agent";
import { StringEnum } from "@earendil-works/pi-ai";
import { Type } from "typebox";

import {
	buildBoard,
	emptyStages,
	type BoardModel,
	type Stage,
	type StageStatus,
} from "./board.ts";
import { prepareRepo, type PreparedRepo } from "./prepare/index.ts";
import {
	FindingStore,
	type FindingState,
	type Verdict,
} from "./findings.ts";
import { Panel } from "./panel.ts";
import { AUDITORS } from "./scan/auditors.ts";
import {
	buildQueue,
	formatScanReport,
	parseScanArgs,
	runScan,
} from "./scan/index.ts";
import { createPiSession } from "./session.ts";
import {
	buildValidateQueue,
	defaultConcurrency,
	formatValidateReport,
	parseValidateArgs,
	runValidate,
	votersFromPanel,
} from "./validate/index.ts";

// Read when used rather than at import time. A module-level constant is
// resolved the instant the file is imported, which makes both of these
// impossible to point somewhere else -- and the launcher sets them, so a test
// that wants a scratch config dir has no way in.
const agentDir = (): string =>
	process.env.PI_CODING_AGENT_DIR ?? `${process.env.HOME ?? ""}/.strike/agent`;
const strikeHome = (): string =>
	process.env.STRIKE_HOME ?? `${process.env.HOME ?? ""}/.strike`;

/** Session entry type for the trajectory log (training data, later). */
const TRAJECTORY_TYPE = "strike-event";

interface RunMeta {
	id: string;
	target: string;
	commit?: string;
	startedAt: string;
}

/**
 * A run is scoped to a target repo, not to a pi session.
 *
 * A security review outlives the terminal it was started in — Scan alone can
 * take hours across a large repo — so the findings live under STRIKE_HOME keyed
 * by target, and reopening Strike in the same repo resumes the same board
 * rather than starting an empty one.
 */
function openRun(cwd: string): { meta: RunMeta; store: FindingStore } {
	const id = cwd.replace(/[^A-Za-z0-9._-]/g, "_").replace(/^_+/, "");
	const dir = join(strikeHome(), "runs", id);
	mkdirSync(dir, { recursive: true });

	const metaPath = join(dir, "run.json");
	let meta: RunMeta;
	if (existsSync(metaPath)) {
		meta = JSON.parse(readFileSync(metaPath, "utf8")) as RunMeta;
	} else {
		meta = {
			id,
			target: cwd.split("/").pop() || cwd,
			startedAt: new Date().toISOString(),
		};
		writeFileSync(metaPath, `${JSON.stringify(meta, null, 2)}\n`);
	}

	return { meta, store: new FindingStore(join(dir, "findings.jsonl")) };
}

export default function strikeExtension(pi: ExtensionAPI): void {
	const stages: Record<Stage, StageStatus> = emptyStages();
	let run: { meta: RunMeta; store: FindingStore } | undefined;
	let panel: Panel | undefined;
	let prepared: PreparedRepo | undefined;
	let boardWidth = 100;
	let scanning = false;
	let scanAbort: AbortController | undefined;
	let validating = false;
	let validateAbort: AbortController | undefined;

	function board(ctx: ExtensionContext): void {
		if (!run) return;
		const m: BoardModel = {
			target: run.meta.target,
			commit: run.meta.commit,
			panel: panel?.assignments ?? {},
			stages,
			findings: run.store.all(),
			eventCount: run.store.eventCount,
		};
		ctx.ui.setWidget("strike", buildBoard(m, boardWidth));
	}

	/**
	 * Mirror every store event into the session as a custom entry.
	 *
	 * The same side-effect-of-ordinary-use trick leanpi uses: the record needed
	 * to train on later (what was claimed, who claimed it, what the panel said)
	 * is captured while doing the work, rather than by a separate collection run.
	 */
	function logStep(action: string, data: unknown): void {
		pi.appendEntry(TRAJECTORY_TYPE, { action, at: new Date().toISOString(), data });
	}

	pi.on("session_start", async (_event, ctx) => {
		run = openRun(ctx.cwd);

		try {
			panel = await Panel.load(agentDir());
		} catch (err) {
			ctx.ui.notify(`strike: could not load the model panel: ${err}`, "error");
		}

		// The degraded-panel warning is surfaced at every start, not once at
		// wiring time. A run whose Validate stage has no independent counterpoint
		// still produces findings and agreement numbers -- they just do not mean
		// what they appear to mean, and that is worth being told every time.
		for (const w of panel?.warnings ?? []) {
			ctx.ui.notify(`strike: ${w}`, "warning");
		}

		// Prepare: build the knowledge base Scan fans out over. This is not
		// gated on a model or a network — it is pure filesystem analysis — so at
		// least one pipeline stage is real even when every model is down.
		stages.prepare = { kind: "running", done: 0, total: 0 };
		board(ctx);
		try {
			prepared = prepareRepo(ctx.cwd);
			stages.prepare = { kind: "done" };
			logStep("prepare", {
				files: prepared.repomap.files.length,
				units: prepared.units.length,
				bands: prepared.threat.bands,
				summary: prepared.summary,
			});
			for (const line of prepared.summary) ctx.ui.notify(`strike: ${line}`, "info");
		} catch (err) {
			stages.prepare = { kind: "failed", reason: String(err) };
			ctx.ui.notify(`strike: Prepare failed: ${err}`, "error");
		}
		board(ctx);
	});

	pi.registerCommand("strike", {
		description: "Show the finding board, or list/inspect findings",
		handler: async (args, ctx) => {
			if (!run) return;
			const [sub, ...rest] = args.trim().split(/\s+/);

			if (sub === "list" || sub === "") {
				const findings = run.store.all();
				if (findings.length === 0) {
					ctx.ui.notify("strike: no findings yet", "info");
					return;
				}
				for (const f of findings) {
					ctx.ui.notify(
						`${f.id}  [${f.state}]  ${f.bugClass}  ${f.file}:${f.line}  ${f.title}`,
						"info",
					);
				}
				return;
			}

			if (sub === "show") {
				const f = run.store.get(rest[0] ?? "");
				if (!f) {
					ctx.ui.notify(`strike: no finding ${rest[0]}`, "error");
					return;
				}
				ctx.ui.notify(
					[
						`${f.id} [${f.state}] ${f.bugClass}`,
						`${f.file}:${f.line}${f.func ? ` in ${f.func}` : ""}`,
						`found by ${f.auditor} (${f.auditorModel})`,
						``,
						f.hypothesis,
						``,
						...f.evidence.map((e) => `  | ${e}`),
						...f.votes.map(
							(v) => `  vote ${v.model} ${v.verdict}: ${v.rationale}`,
						),
					].join("\n"),
					"info",
				);
				return;
			}

			if (sub === "prepare") {
				const p = prepared ?? (prepared = prepareRepo(ctx.cwd));
				ctx.ui.notify(p.summary.join("\n"), "info");
				return;
			}

			if (sub === "auditors") {
				const lines = AUDITORS.map(
					(a) =>
						`  ${a.name.padEnd(11)} ${a.langs.join("/")}  ` +
						`${a.universal ? "every function" : `sinks: ${a.sinks.join(", ")}`}\n` +
						`              ${a.summary}`,
				);
				ctx.ui.notify(["auditors:", ...lines].join("\n"), "info");
				return;
			}

			if (sub === "scan") {
				await scan(rest, ctx);
				return;
			}

			if (sub === "validate") {
				await validate(rest, ctx);
				return;
			}

			if (sub === "panel") {
				const lines = Object.entries(panel?.assignments ?? {}).map(
					([r, m]) => `  ${r}: ${m}`,
				);
				const eps = (panel?.file.endpoints ?? []).map(
					(e) => `  ${e.alias}: ${e.status} (${e.base_url})`,
				);
				ctx.ui.notify(
					["panel:", ...lines, "endpoints:", ...eps].join("\n"),
					panel?.degraded ? "warning" : "info",
				);
				return;
			}

			ctx.ui.notify(
				"usage: /strike [list|show <id>|panel|prepare|auditors|scan|validate]\n" +
					"  scan [--limit N] [--auditor NAME] [--unit KEY] [--concurrency N]\n" +
					"       [--resume] [--dry-run]\n" +
					"  validate [--limit N] [--concurrency N] [--redo] [--dry-run]",
				"info",
			);
		},
	});

	/**
	 * Run the Scan stage.
	 *
	 * Everything expensive is gated on a check that would otherwise fail deep
	 * inside a worker, one function at a time, hundreds of times: no run, no
	 * knowledge base, no model. A scan that discovers on job 1 that the endpoint
	 * is dead should say so once and stop, not emit 900 identical errors.
	 */
	async function scan(argv: string[], ctx: ExtensionContext): Promise<void> {
		if (!run) return;
		if (scanning) {
			ctx.ui.notify("strike: a scan is already running (esc to abort)", "warning");
			return;
		}

		const args = parseScanArgs(argv);
		for (const u of args.unknown) {
			ctx.ui.notify(`strike: ${u}`, "warning");
		}
		if (args.unknown.length > 0) return;

		const kb = prepared ?? (prepared = prepareRepo(ctx.cwd));

		if (kb.units.length === 0) {
			ctx.ui.notify(
				"strike: Prepare indexed no functions, so there is nothing to scan. " +
					"That is a Prepare problem, not a clean repo — check /strike prepare.",
				"error",
			);
			return;
		}

		const jobs = buildQueue(kb.units, {
			limit: args.limit,
			auditors: args.auditors,
			units: args.units,
			skip: args.resume ? run.store.scannedPairs() : undefined,
		});

		if (args.dryRun) {
			const lines = jobs.map(
				(j) =>
					`  ${j.auditor.name.padEnd(11)} ${j.unit.file}:${j.unit.name} ` +
					`(${j.unit.maxRisk}, prio ${j.unit.priority})`,
			);
			ctx.ui.notify(
				[`scan would run ${jobs.length} pass(es):`, ...lines.slice(0, 60)].join("\n"),
				"info",
			);
			return;
		}

		if (jobs.length === 0) {
			ctx.ui.notify("strike: nothing to scan with those filters", "warning");
			return;
		}

		const model = panel?.model("auditor");
		if (!model) {
			ctx.ui.notify(
				"strike: no auditor model is live, so Scan cannot run. /strike panel " +
					"shows what resolved; relaunch strike once a server is up.",
				"error",
			);
			return;
		}

		scanning = true;
		scanAbort = new AbortController();
		stages.scan = { kind: "running", done: 0, total: jobs.length };
		board(ctx);
		ctx.ui.notify(
			`strike: scanning ${jobs.length} pass(es) with ` +
				`${panel?.assignments.auditor ?? "?"}`,
			"info",
		);

		try {
			const report = await runScan({
				prepared: kb,
				store: run.store,
				modelId: panel?.assignments.auditor ?? "unknown",
				model,
				agentDir: agentDir(),
				cwd: ctx.cwd,
				createSession: createPiSession,
				limit: args.limit,
				auditors: args.auditors,
				units: args.units,
				concurrency: args.concurrency ?? panel?.slots("auditor") ?? 1,
				resume: args.resume,
				signal: scanAbort.signal,
				onProgress: (done, total, label) => {
					stages.scan = { kind: "running", done, total };
					ctx.ui.setStatus("strike", `scan ${done}/${total}  ${label}`);
					board(ctx);
				},
			});

			stages.scan = report.aborted
				? { kind: "failed", reason: "aborted" }
				: { kind: "done" };
			logStep("scan", report);
			for (const line of formatScanReport(report)) {
				ctx.ui.notify(`strike: ${line}`, report.failures.length ? "warning" : "info");
			}
		} catch (err) {
			stages.scan = { kind: "failed", reason: String(err) };
			ctx.ui.notify(`strike: Scan failed: ${err}`, "error");
		} finally {
			scanning = false;
			scanAbort = undefined;
			ctx.ui.setStatus("strike", "");
			board(ctx);
		}
	}

	/**
	 * Run the Validate stage: a panel of blind voters over every finding the
	 * panel has not already decided.
	 *
	 * The panel check runs before the queue is even built, and the dry run
	 * before it: a validate with no counterpoint model is a self-debate, and a
	 * user exploring the queue on a machine with no live endpoint should still
	 * get an answer.
	 */
	async function validate(argv: string[], ctx: ExtensionContext): Promise<void> {
		if (!run) return;
		if (validating) {
			ctx.ui.notify("strike: a validate is already running (esc to abort)", "warning");
			return;
		}

		const args = parseValidateArgs(argv);
		for (const u of args.unknown) {
			ctx.ui.notify(`strike: ${u}`, "warning");
		}
		if (args.unknown.length > 0) return;

		const kb = prepared ?? (prepared = prepareRepo(ctx.cwd));

		const voters = panel ? votersFromPanel(panel) : [];
		if (voters.length === 0) {
			ctx.ui.notify(
				"strike: no counterpoint or debater model is live, so Validate cannot run. " +
					"/strike panel shows what resolved; relaunch strike once a server is up.",
				"error",
			);
			return;
		}

		const jobs = buildValidateQueue(run.store, voters, {
			limit: args.limit,
			redo: args.redo,
		});

		if (args.dryRun) {
			const lines = jobs.map(
				(j) =>
					`  ${j.voter.role.padEnd(12)} (${j.voter.modelId})  ${j.finding.id}  ` +
					`${j.finding.bugClass} ${j.finding.file}:${j.finding.line}`,
				);
			ctx.ui.notify(
				[`validate would run ${jobs.length} voter pass(es):`, ...lines.slice(0, 60)].join("\n"),
				"info",
			);
			return;
		}

		if (jobs.length === 0) {
			ctx.ui.notify(
				"strike: nothing to validate — every finding has been decided, or there " +
					"are no findings yet (run a scan first). Use --redo to re-panel.",
				"warning",
			);
			return;
		}

		validating = true;
		validateAbort = new AbortController();
		stages.validate = { kind: "running", done: 0, total: jobs.length };
		board(ctx);
		const voterNames = voters.map((v) => v.modelId).join(" + ");
		ctx.ui.notify(
			`strike: panel ${jobs.length} pass(es) over the board with ${voterNames}` +
				(panel?.degraded ? " — DEGRADED panel, see /strike panel" : ""),
			"info",
		);

		try {
			const report = await runValidate({
				prepared: kb,
				store: run.store,
				voters,
				degraded: panel?.degraded ?? true,
				agentDir: agentDir(),
				cwd: ctx.cwd,
				createSession: createPiSession,
				limit: args.limit,
				concurrency: args.concurrency ?? defaultConcurrency(panel!, voters),
				redo: args.redo,
				signal: validateAbort.signal,
				onProgress: (done, total, label) => {
					stages.validate = { kind: "running", done, total };
					ctx.ui.setStatus("strike", `validate ${done}/${total}  ${label}`);
					board(ctx);
				},
			});

			stages.validate = report.aborted
				? { kind: "failed", reason: "aborted" }
				: { kind: "done" };
			logStep("validate", report);
			for (const line of formatValidateReport(report)) {
				ctx.ui.notify(
					`strike: ${line}`,
					report.failures.length || report.degraded ? "warning" : "info",
				);
			}
		} catch (err) {
			stages.validate = { kind: "failed", reason: String(err) };
			ctx.ui.notify(`strike: Validate failed: ${err}`, "error");
		} finally {
			validating = false;
			validateAbort = undefined;
			ctx.ui.setStatus("strike", "");
			board(ctx);
		}
	}

	// -----------------------------------------------------------------------
	// Tools
	//
	// Slice 0 exposes the store to the model so interactive triage works and the
	// spine is demonstrable end to end. The pipeline stages will drive the same
	// store programmatically rather than through these.
	// -----------------------------------------------------------------------

	pi.registerTool({
		name: "strike_finding_add",
		label: "Record finding",
		description:
			"Record a candidate security finding. State the hypothesis as a claim " +
			"that could be refuted, and include the code that supports it — a " +
			"finding with no evidence cannot be validated by the panel.",
		parameters: Type.Object({
			title: Type.String({ description: "One line, e.g. 'heap overflow in parse_hdr'" }),
			bugClass: Type.String({ description: "CWE id where known, e.g. CWE-787" }),
			file: Type.String(),
			line: Type.Number({
				description: "Line of the defect. Count carefully from the file you read.",
			}),
			// Required, not optional. Models are poor line counters -- the first
			// baseline run against the corpus put two correct findings ~80 lines
			// from the truth while naming the right function every time. The
			// function is the durable identity of a finding: it survives edits,
			// and it is what dedup and scoring can actually rely on.
			func: Type.String({
				description:
					"Enclosing function name. Required — it identifies the defect " +
					"even when the line number is off.",
			}),
			hypothesis: Type.String({
				description: "Why this is a bug, as a refutable claim",
			}),
			evidence: Type.Array(Type.String(), {
				description: "Code excerpts or call paths supporting the hypothesis",
			}),
		}),
		async execute(_id, params, _signal, _onUpdate, ctx) {
			if (!run) throw new Error("no active strike run");
			const id = run.store.add({
				...params,
				auditor: "interactive",
				auditorModel: panel?.assignments.auditor ?? "unknown",
			});
			logStep("finding_add", { id, ...params });
			board(ctx);
			return {
				content: [{ type: "text", text: `recorded finding ${id}` }],
				details: { id },
			};
		},
	});

	pi.registerTool({
		name: "strike_finding_list",
		label: "List findings",
		description: "List findings on the board, optionally filtered by state.",
		parameters: Type.Object({
			state: Type.Optional(
				StringEnum(
					[
						"hypothesized",
						"contested",
						"survived",
						"refuted",
						"deduped",
						"proven",
						"unprovable",
						"patched",
						"validated",
					],
					{ description: "Only findings in this state" },
				),
			),
		}),
		async execute(_id, params, _signal, _onUpdate, _ctx) {
			if (!run) throw new Error("no active strike run");
			const all = run.store.all();
			const sel = params.state
				? all.filter((f) => f.state === (params.state as FindingState))
				: all;
			const text = sel.length
				? sel
						.map(
							(f) =>
								`${f.id} [${f.state}] ${f.bugClass} ${f.file}:${f.line} — ${f.title}`,
						)
						.join("\n")
				: "(no findings)";
			return {
				content: [{ type: "text", text }],
				details: { count: sel.length },
			};
		},
	});

	pi.registerTool({
		name: "strike_finding_vote",
		label: "Vote on finding",
		description:
			"Cast a panel vote on a finding. Argue from the code, not from the " +
			"auditor's confidence.",
		parameters: Type.Object({
			id: Type.String(),
			verdict: StringEnum(["affirm", "refute", "abstain"]),
			rationale: Type.String({ description: "The argument, grounded in the code" }),
		}),
		async execute(_id, params, _signal, _onUpdate, ctx) {
			if (!run) throw new Error("no active strike run");
			if (!run.store.get(params.id)) {
				throw new Error(`no finding ${params.id}`);
			}
			run.store.vote(params.id, {
				voter: "interactive",
				model: panel?.assignments.auditor ?? "unknown",
				verdict: params.verdict as Verdict,
				rationale: params.rationale,
			});
			logStep("vote", params);
			board(ctx);
			return {
				content: [{ type: "text", text: `vote recorded on ${params.id}` }],
				details: {},
			};
		},
	});

	pi.on("session_shutdown", async () => {
		// Stop handing out new passes. Findings, votes and coverage from the work
		// that already finished are on disk, so a run killed halfway is resumable
		// rather than lost.
		scanAbort?.abort();
		validateAbort?.abort();
		run = undefined;
		panel = undefined;
	});
}
