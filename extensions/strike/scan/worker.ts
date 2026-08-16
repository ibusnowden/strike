/**
 * worker.ts — run ONE auditor over ONE function as a nested agent session.
 *
 * This is where the task layer actually lives. pi ships no task, plan, or
 * subagent tool (see docs/pi-source-map.md), so everything below — the tool
 * allowlist, the turn budget, the stop condition, the shared state — is Strike's
 * to build on top of `createAgentSession`.
 *
 * Three decisions here are load-bearing.
 *
 * TOOLS ARE BUILT PER JOB, NOT REGISTERED ONCE. leanpi hands its roles the
 * parent's registered tool objects so they share one Lean process. Strike wants
 * the opposite property: each pass must be pinned to its own unit, so that
 * `strike_finding_add` can stamp the auditor and the function without trusting
 * the model to say which one it was. Registering one tool that reads a mutable
 * "current job" would be a race the moment two passes run at once, and the
 * corruption — a finding attributed to the wrong function — is invisible in the
 * output. So the tools are constructed fresh, closing over the job.
 *
 * THE AUDITOR CANNOT WRITE OR EXECUTE ANYTHING. `noTools: "all"` plus an
 * explicit `customTools` list means no bash, no write, no edit — not by prompt
 * but by construction, which is the same enforcement-in-the-registry rule `sun`
 * settled on for `/plan`. An auditor reading hostile code has no legitimate need
 * to run it; Prove does that, later, in a container.
 *
 * BUDGET IS ENFORCED BY THE CALLER. Nothing in pi counts turns for you. A pass
 * with no cap will happily spend a single-slot inference server for an hour on
 * one function, and with 12 functions in the corpus and thousands in a real
 * repo, that is the whole run. Count `turn_start`, abort past the cap, and KEEP
 * what the pass already recorded — findings are written to the store as they are
 * made, so an aborted pass loses only its closing summary.
 */

import { Type } from "typebox";

import type { ToolDefinition } from "@earendil-works/pi-coding-agent";

import type { FindingStore, ScanRecord } from "../findings.ts";
import type { PreparedRepo, ScanUnit } from "../prepare/index.ts";
import type { Auditor } from "./auditors.ts";
import {
	PathEscape,
	auditTask,
	formatContext,
	formatHits,
	searchRepo,
	sourceView,
	unitContext,
} from "./view.ts";

/** Hits returned by one strike_search call. */
const MAX_HITS = 60;

/**
 * The slice of pi's AgentSession this module uses.
 *
 * Narrowed to three members on purpose: it is the seam the tests inject a fake
 * through, and a scan orchestrator that can only be exercised with a live
 * 754B-parameter model on a SLURM node is a scan orchestrator that never gets
 * tested. `yc` learned that as a general rule; `tapeout` learned it specifically
 * as "207 green tests over a store with zero coverage".
 */
export interface SessionLike {
	subscribe(listener: (event: any) => void): (() => void) | void;
	prompt(task: string): Promise<unknown>;
	abort(): void;
}

export interface SessionSpec {
	cwd: string;
	agentDir: string;
	model: unknown;
	systemPrompt: string;
	tools: ToolDefinition[];
}

export type SessionFactory = (spec: SessionSpec) => Promise<SessionLike>;

export interface AuditJob {
	auditor: Auditor;
	unit: ScanUnit;
}

export interface AuditPassOptions {
	job: AuditJob;
	/** The knowledge base: source root, call graph, symbol index. */
	prepared: PreparedRepo;
	store: FindingStore;
	/** Model id recorded on findings and on the coverage event. */
	modelId: string;
	model: unknown;
	agentDir: string;
	/** Working directory for the nested session: the repo under review. */
	cwd: string;
	createSession: SessionFactory;
	onText?: (delta: string) => void;
	/**
	 * Abort from outside: a pass already in flight stops the same way a
	 * turn-budget overrun would, and what it recorded up to that point is kept.
	 */
	signal?: AbortSignal;
}

export interface AuditPassResult extends ScanRecord {
	report: string;
	/** Ids of findings this pass recorded. */
	findingIds: string[];
}

/**
 * Does the closing report argue for a bug that was never recorded?
 *
 * The `ctf` project lost a full GRPO run to a policy that produced prose where
 * an action was required, and the failure was invisible because prose looks like
 * work. Here the same failure would read as a clean function. So the pass checks
 * its own output: a report that names a CWE or calls something vulnerable while
 * the tool was never called is flagged, and the flag is persisted in the
 * coverage record rather than being left to whoever reads the transcript.
 */
export function looksUnreported(report: string, findings: number): boolean {
	if (findings > 0) return false;
	// Deliberately narrow. Matching bare bug words -- "overflow", "injection",
	// "double free" -- fires on every clean report that says a bound IS checked
	// and there is no overflow, and a tripwire that flags most passes is one
	// nobody reads. Auditors are instructed to name the CWE, so a class id in a
	// report with no recorded finding is the specific thing worth surfacing.
	return (
		/\bCWE-\d+/i.test(report) ||
		/\b(?:is|are|it's)\s+(?:an?\s+)?(?:(?:clear|likely|real|genuine|serious|definite)\s+)?(?:vulnerabilit|exploitabl|security\s+(?:bug|flaw|defect))/i.test(
			report,
		)
	);
}

/**
 * Does this "finding" actually say the code is fine?
 *
 * Auditors are told that reporting nothing is a correct outcome, and they still
 * sometimes reach for the tool to announce it — the first full corpus run filed
 * a CWE-787 titled "no memory-safety defect in cfg_run_hook". Prompting alone
 * does not hold here, so the registry enforces it, the same way `sun` enforced
 * `/plan` in the registry rather than the prompt.
 *
 * Matched against the title and the opening of the hypothesis only. A real
 * finding often contains "no bounds check" or "is not validated" further in, and
 * those must not be caught.
 */
export function isCleanVerdict(title: string, hypothesis: string): boolean {
	const head = `${title} — ${hypothesis.slice(0, 160)}`.toLowerCase();
	return /\b(?:no|not a|isn't a|is not a)\s+(?:apparent\s+|obvious\s+|real\s+)?(?:memory[- ]safety\s+)?(?:defects?|bugs?|vulnerabilit(?:y|ies)|issues?|findings?|flaws?|problems?)\b/.test(
		head,
	);
}

/** Compare paths tolerantly — a model may answer with or without a prefix. */
function sameFile(a: string, b: string): boolean {
	const norm = (p: string) => p.replace(/^\.?\//, "");
	return norm(a) === norm(b) || norm(a).endsWith(`/${norm(b)}`) || norm(b).endsWith(`/${norm(a)}`);
}

/** Build the tools for one pass. Fresh per job — see the header. */
export function buildScanTools(opts: {
	prepared: PreparedRepo;
	job: AuditJob;
	store: FindingStore;
	modelId: string;
	onFinding?: (id: string) => void;
}): ToolDefinition[] {
	const { prepared, job, store, modelId } = opts;
	const { unit, auditor } = job;
	const root = prepared.root;
	const callgraph = prepared.callgraph;

	const source: ToolDefinition = {
		name: "strike_source",
		label: "Read source",
		description:
			"Read a range of a file in the repo under review, with real line " +
			"numbers. Use it to check a caller or callee before deciding. Line " +
			"numbers in the output are the file's own — copy them, never count.",
		parameters: Type.Object({
			file: Type.String({ description: "Repo-relative path, e.g. src/cfg.c" }),
			from: Type.Number({ description: "First line (1-indexed, inclusive)" }),
			to: Type.Number({ description: "Last line (inclusive)" }),
		}),
		async execute(_id, params, _signal, _onUpdate, _ctx) {
			try {
				const text = sourceView(root, params.file, params.from, params.to);
				return { content: [{ type: "text", text }], details: {} };
			} catch (err) {
				// A path escape is answered in words rather than thrown: the pass
				// should continue auditing, and the model needs to know the rule it
				// hit to pick a different file.
				const msg =
					err instanceof PathEscape
						? String(err.message)
						: `could not read ${params.file}:${params.from}-${params.to}: ${err}`;
				return {
					content: [{ type: "text", text: msg }],
					details: {},
					isError: true,
				};
			}
		},
	};

	const context: ToolDefinition = {
		name: "strike_context",
		label: "Neighbours",
		description:
			"List the functions that call this one and the ones it calls, with " +
			"their file and line range. A bound may be enforced in the caller, and " +
			"a dangling pointer may only become a double free in the caller.",
		parameters: Type.Object({}),
		async execute(_id, _params, _signal, _onUpdate, _ctx) {
			return {
				content: [{ type: "text", text: formatContext(unitContext(callgraph, unit)) }],
				details: {},
			};
		},
	};

	const search: ToolDefinition = {
		name: "strike_search",
		label: "Search source",
		description:
			"Find every mention of a symbol across the repo, with the enclosing " +
			"function named. Use it for relationships the call graph does not " +
			"model: who else frees this field, who else touches this global, where " +
			"a value comes from. Matched literally, not as a regular expression.",
		parameters: Type.Object({
			pattern: Type.String({
				description: "Literal text, e.g. 'cfg->entries' or 'cfg_log'",
			}),
		}),
		async execute(_id, params, _signal, _onUpdate, _ctx) {
			const files = prepared.repomap.files
				.filter((f) => f.kind === "source" || f.kind === "header")
				.map((f) => f.path);
			const hits = searchRepo(root, files, prepared.symbols, params.pattern, MAX_HITS);
			return {
				content: [{ type: "text", text: formatHits(hits, params.pattern, MAX_HITS) }],
				details: { hits: hits.length },
			};
		},
	};

	const add: ToolDefinition = {
		name: "strike_finding_add",
		label: "Record finding",
		description:
			"Record one real defect. State the hypothesis as a claim that can be " +
			"refuted, and quote the lines that support it. Do NOT call this tool to " +
			"report that a function is clean — say that in your summary instead.",
		parameters: Type.Object({
			title: Type.String({
				description: "One line, e.g. 'unbounded value copy in cfg_parse_line'",
			}),
			bugClass: Type.String({
				description: `CWE id. This auditor covers ${auditor.cwes.join(", ")}.`,
			}),
			func: Type.Optional(
				Type.String({
					description:
						`Function containing the defect. Defaults to ${unit.name}. Set it ` +
						`when the defect is really in another function you read.`,
				}),
			),
			file: Type.Optional(
				Type.String({ description: `Defaults to ${unit.file}.` }),
			),
			line: Type.Number({
				description:
					"Line of the defect, copied from the gutter of the numbered source. " +
					"Must fall inside the function named above.",
			}),
			hypothesis: Type.String({
				description:
					"What input causes it, the path it takes, and the operation that " +
					"goes wrong",
			}),
			evidence: Type.Array(Type.String(), {
				description: "The exact lines that make the claim true, quoted",
			}),
		}),
		async execute(_id, params, _signal, _onUpdate, _ctx) {
			// A "finding" that says the code is fine is a false positive with a
			// polite title: it lands on the board, costs a panel review, and pushes
			// a real finding further down the page. Measured on the first full run,
			// where an auditor filed "no memory-safety defect in cfg_run_hook".
			if (isCleanVerdict(params.title, params.hypothesis)) {
				return {
					content: [
						{
							type: "text",
							text:
								"That reads as a clean verdict, not a defect. Do not record " +
								"findings for code you believe is correct — say so in your " +
								"summary instead. If you did mean to claim a defect, restate " +
								"it as what goes wrong and call this tool again.",
						},
					],
					details: {},
					isError: true,
				};
			}

			// The line is never taken on trust, but the FUNCTION may be named: an
			// auditor that follows a call into cfg_parse_line and finds the bug
			// there is right, and forcing the location back onto the unit would
			// file a correct finding against the wrong function. So the named
			// function is resolved in the symbol index and the line is checked
			// against ITS real range. That keeps the property that matters -- a
			// finding's location is read off the index, never counted by the model,
			// which is what put two correct baseline findings ~80 lines from the
			// truth -- while letting a cross-function finding be recorded honestly.
			const wantFunc = params.func?.trim() || unit.name;
			const wantFile = params.file?.trim();
			const candidates = prepared.symbols.filter(
				(s) => s.name === wantFunc && (!wantFile || sameFile(s.file, wantFile)),
			);
			// `static` helpers share names across files, so an ambiguous name
			// resolves to the file under review before anywhere else — that is the
			// one the auditor was actually reading.
			const target =
				candidates.find((s) => s.file === unit.file) ?? candidates[0];
			if (!target) {
				const near = prepared.symbols
					.filter((s) => s.file === unit.file)
					.map((s) => `${s.name} (${s.startLine}-${s.endLine})`);
				return {
					content: [
						{
							type: "text",
							text:
								`no function named '${wantFunc}'${wantFile ? ` in ${wantFile}` : ""} ` +
								`is indexed. Functions in ${unit.file}: ${near.join(", ")}. ` +
								`Use strike_search to locate it, then call this tool again.`,
						},
					],
					details: {},
					isError: true,
				};
			}

			const line = Math.round(params.line);
			if (line < target.startLine || line > target.endLine) {
				return {
					content: [
						{
							type: "text",
							text:
								`line ${line} is outside ${target.name} ` +
								`(${target.file}:${target.startLine}-${target.endLine}). Copy ` +
								`the number from the gutter of the source you were shown and ` +
								`call this tool again.`,
						},
					],
					details: {},
					isError: true,
				};
			}

			const id = store.add({
				title: params.title,
				bugClass: params.bugClass,
				file: target.file,
				line,
				func: target.name,
				hypothesis: params.hypothesis,
				evidence: params.evidence,
				auditor: auditor.name,
				auditorModel: modelId,
			});
			opts.onFinding?.(id);
			// Name the location the finding was ACTUALLY filed at: a cross-function
			// finding resolves to its own function's file, which is not necessarily
			// the unit's, and a confirmation that names the wrong file teaches the
			// auditor to distrust the gutter numbers.
			return {
				content: [{ type: "text", text: `recorded ${id} at ${target.file}:${line}` }],
				details: { id },
			};
		},
	};

	return [source, context, search, add];
}

/**
 * Run one auditor over one function.
 *
 * Never throws for a model-side failure: a dead endpoint on job 400 of 900 must
 * degrade to one recorded failure, not lose the 399 passes that already
 * succeeded. The error travels back in the record so the orchestrator can report
 * it and a resumed run can retry it.
 */
export async function runAuditPass(
	opts: AuditPassOptions,
): Promise<AuditPassResult> {
	const { job, prepared, store, modelId } = opts;
	const { auditor, unit } = job;
	const started = Date.now();

	const findingIds: string[] = [];
	const tools = buildScanTools({
		prepared,
		job,
		store,
		modelId,
		onFinding: (id) => findingIds.push(id),
	});

	let turns = 0;
	let truncated = false;
	let error: string | undefined;
	const chunks: string[] = [];

	try {
		const session = await opts.createSession({
			cwd: opts.cwd,
			agentDir: opts.agentDir,
			model: opts.model,
			systemPrompt: auditor.systemPrompt,
			tools,
		});

		// External abort uses the same mechanism the turn budget does: abort the
		// session and keep what the pass already recorded.
		const onAbort = () => {
			truncated = true;
			session.abort();
		};
		if (opts.signal) {
			if (opts.signal.aborted) onAbort();
			else opts.signal.addEventListener("abort", onAbort, { once: true });
		}

		const unsubscribe = session.subscribe((event: any) => {
			if (event?.type === "turn_start") {
				turns += 1;
				if (turns > auditor.budget) {
					truncated = true;
					session.abort();
				}
			}
			if (
				event?.type === "message_update" &&
				event.assistantMessageEvent?.type === "text_delta"
			) {
				const delta: string = event.assistantMessageEvent.delta ?? "";
				chunks.push(delta);
				opts.onText?.(delta);
			}
		});

		try {
			await session.prompt(
				auditTask(prepared.root, unit, unitContext(prepared.callgraph, unit)),
			);
		} finally {
			unsubscribe?.();
			opts.signal?.removeEventListener("abort", onAbort);
		}
	} catch (err) {
		error = String(err);
	}

	const report = chunks.join("").trim();
	const record: ScanRecord = {
		key: unit.key,
		auditor: auditor.name,
		model: modelId,
		findings: findingIds.length,
		turns,
		truncated,
		error,
		unreported: looksUnreported(report, findingIds.length) || undefined,
		elapsedS: Number(((Date.now() - started) / 1000).toFixed(1)),
	};
	store.markScanned(record);

	return { ...record, report, findingIds };
}
