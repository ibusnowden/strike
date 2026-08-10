#!/usr/bin/env bun
/**
 * eval/run.ts — score a Strike run against a corpus case.
 *
 * Usage:
 *   bun eval/run.ts <case> [--findings <path/to/findings.jsonl>]
 *   bun eval/run.ts libcfg --check-only     # gate only, score nothing
 *
 * The leakage gate runs FIRST and refuses to score when it trips. That ordering
 * is the whole design: a number produced from a target whose answer was
 * reachable is worse than no number, because it will be believed. `yc` threw
 * away a wave of SWE-Gym results to learn that.
 */

import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";

import { FindingStore } from "../extensions/strike/findings.ts";
import { assertNoLeakage, checkLeakage } from "./harness/leakage.ts";
import { formatScore, score, type Manifest } from "./harness/score.ts";

const CORPUS_DIR = join(import.meta.dir, "corpus");

interface Args {
	caseName: string;
	findingsPath?: string;
	checkOnly: boolean;
}

function parseArgs(argv: string[]): Args {
	const rest = argv.slice(2);
	const caseName = rest.find((a) => !a.startsWith("--"));
	if (!caseName) {
		console.error("usage: bun eval/run.ts <case> [--findings <path>] [--check-only]");
		process.exit(2);
	}
	const fi = rest.indexOf("--findings");
	return {
		caseName,
		findingsPath: fi >= 0 ? rest[fi + 1] : undefined,
		checkOnly: rest.includes("--check-only"),
	};
}

function main(): number {
	const { caseName, findingsPath, checkOnly } = parseArgs(process.argv);

	const caseDir = join(CORPUS_DIR, caseName);
	const manifestPath = join(caseDir, "manifest.json");
	if (!existsSync(manifestPath)) {
		console.error(`no corpus case '${caseName}' (looked for ${manifestPath})`);
		return 2;
	}

	const manifest = JSON.parse(readFileSync(manifestPath, "utf8")) as Manifest;
	const target = join(caseDir, manifest.target);

	// --- the gate -----------------------------------------------------------
	const leaks = checkLeakage(target);
	if (leaks.length > 0) {
		console.error(`LEAKAGE GATE FAILED for ${caseName} — refusing to score.\n`);
		for (const l of leaks) console.error(`  [${l.kind}] ${l.where}: ${l.detail}`);
		console.error(
			"\nAny recall number from this target would measure reading, not finding.",
		);
		return 1;
	}
	console.log(`leakage gate: clean (${caseName})`);

	if (checkOnly) return 0;

	// --- scoring ------------------------------------------------------------
	if (!findingsPath) {
		console.error(
			"no --findings given. Run Strike against " +
				`${target}\nthen pass its ~/.strike/runs/<id>/findings.jsonl here.`,
		);
		return 2;
	}
	if (!existsSync(findingsPath)) {
		console.error(`no findings file at ${findingsPath}`);
		return 2;
	}

	const findings = new FindingStore(findingsPath).all();
	// Refuted and deduped findings are not claims the system is still making, so
	// scoring them as false positives would punish the panel for doing its job.
	const claimed = findings.filter(
		(f) => f.state !== "refuted" && f.state !== "deduped",
	);

	const result = score(claimed, manifest);
	console.log();
	console.log(formatScore(result, manifest));

	return 0;
}

process.exit(main());
