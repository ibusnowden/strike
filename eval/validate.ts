#!/usr/bin/env bun
/**
 * eval/validate.ts — run the Validate stage against a corpus case and measure
 * what the panel changed.
 *
 * Usage:
 *   bun eval/validate.ts libcfg                 # panel every open finding
 *   bun eval/validate.ts libcfg --limit 5       # panel the top 5 by board order
 *   bun eval/validate.ts libcfg --redo          # re-panel, including split ones
 *   bun eval/validate.ts libcfg --dry-run
 *
 * Validate is the stage whose entire value is a PRECISION claim, so it needs
 * to be runnable without a terminal, the same rule that put the eval harness
 * before the pipeline. What this script reports, in addition to the panel
 * report, is the before/after on the answer key:
 *
 *   - precision before and after (the panel's job is to move it),
 *   - how many REAL findings the panel refuted. That number must be zero, and
 *     when it is not, it is the single most important line in the output,
 *     because a panel that filters false positives by also killing the real
 *     bugs has not filtered anything, it has hidden the bugs.
 *
 * The leakage gate runs BEFORE any model is contacted, for the same reason as
 * in eval/scan.ts.
 */

import { existsSync, mkdirSync } from "node:fs";
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { FindingStore } from "../extensions/strike/findings.ts";
import { prepareRepo } from "../extensions/strike/prepare/index.ts";
import { Panel } from "../extensions/strike/panel.ts";
import { createPiSession } from "../extensions/strike/session.ts";
import {
	buildValidateQueue,
	defaultConcurrency,
	formatValidateReport,
	parseValidateArgs,
	runValidate,
	votersFromPanel,
} from "../extensions/strike/validate/index.ts";
import { checkLeakage } from "./harness/leakage.ts";
import { formatScore, score, type Manifest } from "./harness/score.ts";

const CORPUS_DIR = join(import.meta.dir, "corpus");
const RUNS_DIR = join(import.meta.dir, "runs");
const AGENT_DIR =
	process.env.PI_CODING_AGENT_DIR ?? `${process.env.HOME ?? ""}/.strike/agent`;

async function main(): Promise<number> {
	const argv = process.argv.slice(2);
	const caseName = argv.find((a) => !a.startsWith("--") && !isFlagValue(argv, a));
	if (!caseName) {
		console.error(
			"usage: bun eval/validate.ts <case> [--limit N] [--concurrency N]\n" +
				"                                [--redo] [--dry-run]",
		);
		return 2;
	}

	const args = parseValidateArgs(argv.filter((a) => a !== caseName));
	for (const u of args.unknown) console.error(`validate: ${u}`);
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
		console.error(`LEAKAGE GATE FAILED for ${caseName} — refusing to validate.\n`);
		for (const l of leaks) console.error(`  [${l.kind}] ${l.where}: ${l.detail}`);
		return 1;
	}
	console.log(`leakage gate: clean (${caseName})`);

	const findingsPath = join(RUNS_DIR, `${caseName}.findings.jsonl`);
	if (!existsSync(findingsPath)) {
		console.error(
			`no findings for ${caseName} at ${findingsPath} — run the scan first:\n` +
				`  bun eval/scan.ts ${caseName}`,
		);
		return 1;
	}

	// --- knowledge base -----------------------------------------------------
	const prepared = prepareRepo(target);
	for (const line of prepared.summary) console.log(line);

	const panel = await Panel.load(AGENT_DIR);
	for (const w of panel.warnings) console.error(`validate: ${w}`);
	const voters = votersFromPanel(panel);
	if (voters.length === 0) {
		console.error(
			"validate: no counterpoint or debater model resolved. Run bin/wire_panel.py; " +
				"if that reports no live endpoint, the inference job needs resubmitting.",
		);
		return 1;
	}
	const voterNames = voters.map((v) => `${v.role}:${v.modelId}`).join(", ");
	console.log(`panel: ${voterNames}${panel.degraded ? "  [DEGRADED]" : ""}`);

	const store = new FindingStore(findingsPath);

	if (args.dryRun) {
		const jobs = buildValidateQueue(store, voters, {
			limit: args.limit,
			redo: args.redo,
		});
		console.log(`\nwould run ${jobs.length} voter pass(es):`);
		for (const j of jobs) {
			console.log(
				`  ${j.voter.role.padEnd(12)} (${j.voter.modelId})  ${j.finding.id}  ` +
					`${j.finding.bugClass} ${j.finding.file}:${j.finding.line}`,
			);
		}
		return 0;
	}

	// --- the run ------------------------------------------------------------
	const started = Date.now();
	const report = await runValidate({
		prepared,
		store,
		voters,
		degraded: panel.degraded,
		agentDir: AGENT_DIR,
		cwd: target,
		createSession: createPiSession,
		limit: args.limit,
		concurrency: args.concurrency ?? defaultConcurrency(panel, voters),
		redo: args.redo,
		onProgress: (done, total, label) => {
			const secs = ((Date.now() - started) / 1000).toFixed(0);
			console.log(`  [${String(done).padStart(3)}/${total}] ${secs}s  ${label}`);
		},
	});

	console.log();
	for (const line of formatValidateReport(report)) console.log(line);

	// --- what the panel changed ---------------------------------------------
	// "claimed" is what the pipeline still stands behind: everything that has
	// not been refuted or collapsed. Findings Validate has not reached yet
	// (limit, failures) are still claimed — the panel has not vouched for
	// them, but it has not vouched against them either.
	const all = store.all();
	const claimed = all.filter((f) => f.state !== "refuted" && f.state !== "deduped");
	const before = score(all, manifest);
	const after = score(claimed, manifest);

	const realLost = before.matched.filter(
		(m) => !after.matched.some((x) => x.planted.id === m.planted.id),
	);

	console.log();
	console.log("panel effect on the answer key:");
	console.log(
		`  precision  ${(before.precision * 100).toFixed(1)}% -> ` +
			`${(after.precision * 100).toFixed(1)}%  ` +
			`(${before.unmatched.length} FP(s) before, ${after.unmatched.length} after)`,
	);
	console.log(
		`  recall     ${(before.recall * 100).toFixed(1)}% -> ` +
			`${(after.recall * 100).toFixed(1)}%  ` +
			`(${before.matched.length}/${manifest.planted.length} -> ` +
			`${after.matched.length}/${manifest.planted.length} planted still claimed)`,
	);
	if (realLost.length > 0) {
		// The number that must stay zero, stated as such.
		console.error(`  *** the panel refuted REAL findings:`);
		for (const m of realLost) {
			console.error(`    ${m.planted.id} ${m.planted.cwe} ${m.planted.file} — ${m.planted.summary}`);
		}
	}
	console.log();
	console.log(formatScore(after, manifest));
	console.log();
	console.log(`findings: ${findingsPath}`);

	return realLost.length > 0 ? 3 : 0;
}

/** True when `a` is the value of a preceding flag rather than the case name. */
function isFlagValue(argv: string[], a: string): boolean {
	const i = argv.indexOf(a);
	return i > 0 && argv[i - 1].startsWith("--") && !["--redo", "--dry-run"].includes(argv[i - 1]);
}

process.exit(await main());
