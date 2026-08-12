#!/usr/bin/env bun
/**
 * eval/scan.ts — run the Scan stage against a corpus case and score it.
 *
 * Usage:
 *   bun eval/scan.ts libcfg                       # full scan, then score
 *   bun eval/scan.ts libcfg --limit 3 --auditor lifetime
 *   bun eval/scan.ts libcfg --resume              # retry only what failed
 *   bun eval/scan.ts libcfg --fresh               # discard the previous run
 *
 * Scan is the stage whose entire value is a recall claim, so it needs to be
 * runnable without a terminal: an interactive-only pipeline can be demonstrated
 * but not measured, and `frontier`'s rule is that the eval harness comes first.
 *
 * The leakage gate runs BEFORE any model is contacted, for the same reason
 * eval/run.ts gates before scoring — a recall number from a target whose answer
 * was reachable is worse than no number, because it will be believed. Here it
 * also saves an hour of inference on a run that could never have been scored.
 */

import { existsSync, mkdirSync, rmSync } from "node:fs";
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { FindingStore } from "../extensions/strike/findings.ts";
import { prepareRepo } from "../extensions/strike/prepare/index.ts";
import { Panel } from "../extensions/strike/panel.ts";
import {
	buildQueue,
	formatScanReport,
	parseScanArgs,
	runScan,
} from "../extensions/strike/scan/index.ts";
import { createPiSession } from "../extensions/strike/scan/session.ts";
import { checkLeakage } from "./harness/leakage.ts";
import { formatScore, score, type Manifest } from "./harness/score.ts";

const CORPUS_DIR = join(import.meta.dir, "corpus");
const RUNS_DIR = join(import.meta.dir, "runs");
const AGENT_DIR =
	process.env.PI_CODING_AGENT_DIR ?? `${process.env.HOME ?? ""}/.strike/agent`;

async function main(): Promise<number> {
	// `--fresh` is this script's own flag, not the scan's, so it is removed before
	// the shared parser sees it — otherwise it would be reported as unknown by the
	// very check that exists to catch typos.
	const argv = process.argv.slice(2).filter((a) => a !== "--fresh");
	const fresh = process.argv.includes("--fresh");

	const caseName = argv.find((a) => !a.startsWith("--") && !isFlagValue(argv, a));
	if (!caseName) {
		console.error(
			"usage: bun eval/scan.ts <case> [--limit N] [--auditor NAME] [--unit KEY]\n" +
				"                            [--concurrency N] [--resume] [--fresh] [--dry-run]",
		);
		return 2;
	}

	const args = parseScanArgs(argv.filter((a) => a !== caseName));
	for (const u of args.unknown) console.error(`scan: ${u}`);
	if (args.unknown.length > 0) return 2;

	const caseDir = join(CORPUS_DIR, caseName);
	const manifestPath = join(caseDir, "manifest.json");
	if (!existsSync(manifestPath)) {
		console.error(`no corpus case '${caseName}'`);
		return 2;
	}
	const manifest = JSON.parse(readFileSync(manifestPath, "utf8")) as Manifest;
	const target = join(caseDir, manifest.target);

	// --- the gate, before anything expensive -------------------------------
	const leaks = checkLeakage(target);
	if (leaks.length > 0) {
		console.error(`LEAKAGE GATE FAILED for ${caseName} — refusing to scan.\n`);
		for (const l of leaks) console.error(`  [${l.kind}] ${l.where}: ${l.detail}`);
		return 1;
	}
	console.log(`leakage gate: clean (${caseName})`);

	// --- knowledge base -----------------------------------------------------
	const prepared = prepareRepo(target);
	for (const line of prepared.summary) console.log(line);

	if (args.dryRun) {
		const jobs = buildQueue(prepared.units, {
			limit: args.limit,
			auditors: args.auditors,
			units: args.units,
		});
		console.log(`\nwould run ${jobs.length} pass(es):`);
		for (const j of jobs) {
			console.log(
				`  ${j.auditor.name.padEnd(11)} ${j.unit.file}:${j.unit.name} ` +
					`(${j.unit.maxRisk}, prio ${j.unit.priority})`,
			);
		}
		return 0;
	}

	// --- the run ------------------------------------------------------------
	mkdirSync(RUNS_DIR, { recursive: true });
	const findingsPath = join(RUNS_DIR, `${caseName}.findings.jsonl`);
	if (fresh && existsSync(findingsPath)) rmSync(findingsPath);
	const store = new FindingStore(findingsPath);

	const panel = await Panel.load(AGENT_DIR);
	for (const w of panel.warnings) console.error(`scan: ${w}`);
	const model = panel.model("auditor");
	if (!model) {
		console.error(
			"scan: no auditor model resolved. Run bin/wire_panel.py; if that reports " +
				"no live endpoint, the inference job needs resubmitting.",
		);
		return 1;
	}
	const modelId = panel.assignments.auditor ?? "unknown";

	const started = Date.now();
	const report = await runScan({
		prepared,
		store,
		modelId,
		model,
		agentDir: AGENT_DIR,
		ctx: { cwd: target } as any,
		createSession: createPiSession,
		limit: args.limit,
		auditors: args.auditors,
		units: args.units,
		concurrency: args.concurrency ?? panel.slots("auditor"),
		resume: args.resume,
		onProgress: (done, total, label) => {
			const secs = ((Date.now() - started) / 1000).toFixed(0);
			console.log(`  [${String(done).padStart(3)}/${total}] ${secs}s  ${label}`);
		},
	});

	console.log();
	for (const line of formatScanReport(report)) console.log(line);

	// --- score --------------------------------------------------------------
	// Refuted and deduped findings are not claims the system is still making;
	// Scan produces neither yet, but the filter is applied identically to
	// eval/run.ts so the two paths cannot drift into reporting different numbers
	// for the same findings file.
	const claimed = store.all().filter((f) => f.state !== "refuted" && f.state !== "deduped");
	console.log();
	console.log(formatScore(score(claimed, manifest), manifest));
	console.log();
	console.log(`findings: ${findingsPath}`);

	return 0;
}

/** True when `a` is the value of a preceding flag rather than the case name. */
function isFlagValue(argv: string[], a: string): boolean {
	const i = argv.indexOf(a);
	return i > 0 && argv[i - 1].startsWith("--") && !["--resume", "--fresh", "--dry-run"].includes(argv[i - 1]);
}

process.exit(await main());
