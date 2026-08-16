/**
 * scan/index.ts — the fan-out.
 *
 * Prepare produced a ranked list of functions; the registry says which auditors
 * apply to each. This turns that cross product into a queue and walks it,
 * writing findings and coverage into the store as it goes.
 *
 * WHY FAN-OUT IS NOT FOR SPEED. The live DeepSeek-V4-Flash server reports
 * `total_slots: 1`, so concurrent requests queue behind one another and
 * parallelism buys nothing in wall clock — the same measurement leanpi made
 * about GLM-5.2 and the same conclusion: delegation here is a CONTEXT-ISOLATION
 * device. Each auditor sees one function, one checklist, and its own neighbours,
 * instead of one model holding a whole repo and four bug classes at once. So the
 * default concurrency is read from the endpoint's slot count rather than guessed
 * at, and it defaults to 1 when we cannot tell. A hardcoded 8 would look like
 * throughput while actually just deepening a queue and multiplying the ways a
 * timeout can land mid-pass.
 *
 * WHY THE QUEUE IS CAPPED BY FUNCTIONS, NOT BY JOBS. `--limit` bounds how many
 * FUNCTIONS are audited, and every applicable auditor still runs on each one.
 * Cutting the job list instead would silently drop the last auditors of the last
 * function — and since the registry is ordered, that is always the same
 * auditors, producing a coverage hole with a systematic shape that no summary
 * statistic would reveal.
 */

import type { FindingStore } from "../findings.ts";
import { scanPairKey } from "../findings.ts";
import type { PreparedRepo, ScanUnit } from "../prepare/index.ts";
import { AUDITORS, selectAuditors, unauditedLanguages, type Auditor } from "./auditors.ts";
import { runAuditPass, type AuditJob, type SessionFactory } from "./worker.ts";

export interface ScanOptions {
	prepared: PreparedRepo;
	store: FindingStore;
	modelId: string;
	model: unknown;
	agentDir: string;
	/** Working directory for the nested sessions: the repo under review. */
	cwd: string;
	createSession: SessionFactory;
	/** Max FUNCTIONS to audit, highest threat priority first. */
	limit?: number;
	/** Restrict to these auditor names. */
	auditors?: string[];
	/** Restrict to these unit keys. */
	units?: string[];
	/** Concurrent passes. Defaults to 1; see the header. */
	concurrency?: number;
	/** Skip (unit, auditor) pairs that already succeeded in this run. */
	resume?: boolean;
	registry?: Auditor[];
	onProgress?: (done: number, total: number, label: string) => void;
	signal?: AbortSignal;
}

export interface ScanReport {
	/** Jobs that ran, including failures. */
	passes: number;
	/** Distinct functions that got at least one pass that did not fail. */
	units: number;
	findings: number;
	failures: Array<{ key: string; auditor: string; error: string }>;
	/** Passes cut off by their turn budget. */
	truncated: number;
	/** Passes that argued for a bug in prose but recorded none. */
	unreported: number;
	/** Passes this queue would have contained but resume already had. */
	skipped: number;
	/** Languages present in the repo that no auditor covers. */
	unaudited: string[];
	byAuditor: Record<string, { passes: number; findings: number }>;
	elapsedS: number;
	aborted: boolean;
}

/**
 * The cross product, ordered.
 *
 * Units keep Prepare's priority order, and auditors keep registry order within a
 * unit, so an interrupted scan has audited the highest-threat functions
 * completely rather than every function partially.
 */
export function buildQueue(
	units: ScanUnit[],
	opts: {
		limit?: number;
		auditors?: string[];
		units?: string[];
		registry?: Auditor[];
		skip?: ReadonlySet<string>;
	} = {},
): AuditJob[] {
	const registry = opts.registry ?? AUDITORS;
	const wantAuditor = opts.auditors ? new Set(opts.auditors) : undefined;
	const wantUnit = opts.units ? new Set(opts.units) : undefined;

	let selected = units;
	if (wantUnit) selected = selected.filter((u) => wantUnit.has(u.key));
	if (opts.limit !== undefined) selected = selected.slice(0, Math.max(0, opts.limit));

	const jobs: AuditJob[] = [];
	for (const unit of selected) {
		for (const auditor of selectAuditors(unit, registry)) {
			if (wantAuditor && !wantAuditor.has(auditor.name)) continue;
			if (opts.skip?.has(scanPairKey(unit.key, auditor.name))) continue;
			jobs.push({ unit, auditor });
		}
	}
	return jobs;
}

/** Run `jobs` with at most `n` in flight, preserving per-job independence. */
async function pool<T>(
	jobs: T[],
	n: number,
	run: (job: T, index: number) => Promise<void>,
): Promise<void> {
	const width = Math.max(1, Math.floor(n));
	let next = 0;
	const workers = Array.from({ length: Math.min(width, jobs.length) }, async () => {
		for (;;) {
			const i = next++;
			if (i >= jobs.length) return;
			await run(jobs[i], i);
		}
	});
	await Promise.all(workers);
}

export async function runScan(opts: ScanOptions): Promise<ScanReport> {
	const started = Date.now();
	const { prepared, store } = opts;
	const registry = opts.registry ?? AUDITORS;

	const queueOpts = {
		limit: opts.limit,
		auditors: opts.auditors,
		units: opts.units,
		registry,
	};
	const skip = opts.resume ? store.scannedPairs() : undefined;
	const jobs = buildQueue(prepared.units, { ...queueOpts, skip });

	// What resume actually saved: pairs this queue would have contained, not
	// every pair the store has ever seen. A `--limit 3` resume after a full scan
	// would otherwise claim to have skipped the whole repo.
	const before = skip ? buildQueue(prepared.units, queueOpts).length - jobs.length : 0;

	// Counted from the passes that actually ran, not from the queue. An aborted
	// or half-failed scan that reported the queue's size would claim coverage of
	// functions nobody looked at, which is the one number in this report that
	// must never be optimistic.
	const touched = new Set<string>();

	const report: ScanReport = {
		passes: 0,
		units: 0,
		findings: 0,
		failures: [],
		truncated: 0,
		unreported: 0,
		skipped: before,
		unaudited: unauditedLanguages(prepared.units, registry),
		byAuditor: {},
		elapsedS: 0,
		aborted: false,
	};

	let done = 0;
	await pool(jobs, opts.concurrency ?? 1, async (job) => {
		if (opts.signal?.aborted) {
			report.aborted = true;
			return;
		}

		const result = await runAuditPass({
			job,
			prepared,
			store,
			modelId: opts.modelId,
			model: opts.model,
			agentDir: opts.agentDir,
			cwd: opts.cwd,
			createSession: opts.createSession,
			signal: opts.signal,
		});

		report.passes += 1;
		// A pass that failed did not audit anything, so it does not make its
		// function count as touched.
		if (!result.error) touched.add(job.unit.key);
		report.findings += result.findings;
		if (result.truncated) report.truncated += 1;
		if (result.unreported) report.unreported += 1;
		if (result.error) {
			report.failures.push({
				key: job.unit.key,
				auditor: job.auditor.name,
				error: result.error,
			});
		}

		const acc = report.byAuditor[job.auditor.name] ?? { passes: 0, findings: 0 };
		acc.passes += 1;
		acc.findings += result.findings;
		report.byAuditor[job.auditor.name] = acc;

		done += 1;
		opts.onProgress?.(done, jobs.length, `${job.auditor.name} ${job.unit.name}`);
	});

	report.units = touched.size;
	report.elapsedS = Number(((Date.now() - started) / 1000).toFixed(1));
	return report;
}

export interface ScanArgs {
	limit?: number;
	auditors?: string[];
	units?: string[];
	concurrency?: number;
	resume: boolean;
	dryRun: boolean;
	/** Flags that were not understood, reported rather than ignored. */
	unknown: string[];
}

/**
 * Parse `/strike scan` flags.
 *
 * Unknown flags are collected, not ignored. A mistyped `--limt 5` that silently
 * scans the whole repo is a surprising bill on a single-slot server, and a
 * mistyped `--auditor inection` that silently scans with all of them is a result
 * the reader will misattribute.
 */
export function parseScanArgs(argv: string[]): ScanArgs {
	const out: ScanArgs = { resume: false, dryRun: false, unknown: [] };
	const auditors: string[] = [];
	const units: string[] = [];

	for (let i = 0; i < argv.length; i++) {
		const a = argv[i];
		if (!a) continue;
		const value = () => argv[++i];
		switch (a) {
			case "--limit":
				out.limit = Number(value());
				break;
			case "--auditor":
				auditors.push(...String(value() ?? "").split(",").filter(Boolean));
				break;
			case "--unit":
				units.push(...String(value() ?? "").split(",").filter(Boolean));
				break;
			case "--concurrency":
				out.concurrency = Number(value());
				break;
			case "--resume":
				out.resume = true;
				break;
			case "--dry-run":
				out.dryRun = true;
				break;
			default:
				out.unknown.push(
					a.startsWith("--") ? `unknown flag ${a}` : `unexpected argument '${a}'`,
				);
		}
	}

	if (auditors.length) out.auditors = auditors;
	if (units.length) out.units = units;
	if (out.limit !== undefined && !Number.isFinite(out.limit)) {
		out.unknown.push("--limit needs a number");
		out.limit = undefined;
	}
	if (out.concurrency !== undefined && !Number.isFinite(out.concurrency)) {
		out.unknown.push("--concurrency needs a number");
		out.concurrency = undefined;
	}

	const known = new Set(AUDITORS.map((x) => x.name));
	for (const name of out.auditors ?? []) {
		if (!known.has(name)) out.unknown.push(`no auditor named '${name}'`);
	}

	return out;
}

/**
 * The scan report, in words.
 *
 * Failures, budget truncations and prose-only passes are stated even when the
 * scan otherwise went well, because each one is coverage the run did not get
 * while looking exactly like coverage it did.
 */
export function formatScanReport(r: ScanReport): string[] {
	const out: string[] = [];
	out.push(
		`scan: ${r.passes} pass(es) over ${r.units} function(s) in ${r.elapsedS}s — ` +
			`${r.findings} finding(s)`,
	);
	for (const [name, acc] of Object.entries(r.byAuditor)) {
		out.push(`scan:   ${name.padEnd(11)} ${acc.passes} pass(es), ${acc.findings} finding(s)`);
	}
	if (r.skipped > 0) out.push(`scan: ${r.skipped} pass(es) skipped, already done (resume)`);
	if (r.truncated > 0) {
		out.push(
			`scan: ${r.truncated} pass(es) were cut short mid-pass — their conclusions are partial`,
		);
	}
	if (r.unreported > 0) {
		out.push(
			`scan: ${r.unreported} pass(es) described a bug but recorded none; ` +
				`those functions are NOT cleared`,
		);
	}
	for (const f of r.failures) {
		out.push(`scan: FAILED ${f.auditor} on ${f.key}: ${f.error}`);
	}
	if (r.failures.length > 0) {
		out.push(`scan: rerun with /strike scan --resume to retry only the failures`);
	}
	if (r.unaudited.length > 0) {
		out.push(
			`scan: no auditor covers ${r.unaudited.join(", ")} — those functions were ` +
				`not reviewed, not cleared`,
		);
	}
	if (r.aborted) out.push("scan: aborted; completed passes are kept");
	return out;
}
