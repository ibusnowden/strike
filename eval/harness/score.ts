/**
 * score.ts — turn a set of findings into numbers that mean something.
 *
 * Two things here are easy to get quietly wrong, and both would flatter Strike:
 *
 * 1. MATCHING. If "did the scanner find the planted bug?" is decided by exact
 *    line equality, a correct finding reported one line off counts as both a
 *    miss AND a false positive — recall and precision both lie, in opposite
 *    directions. So a finding matches on the enclosing function or a line range,
 *    and the CWE class is scored SEPARATELY rather than being folded into the
 *    match. "Found the bug, called it the wrong class" is a real and different
 *    outcome from "did not find the bug".
 *
 * 2. AGREEMENT. Raw agreement between two models is close to meaningless on a
 *    corpus with a lopsided base rate: if 90% of candidates are false positives,
 *    two raters who blindly say "false positive" agree 90% of the time while
 *    carrying no information at all. Cohen's kappa corrects for agreement
 *    expected by chance, so it is what the panel reports. (`frontier` learned
 *    this on the s2 calibration review: read kappa, not raw agreement.)
 */

import type { Finding } from "../../extensions/strike/findings.ts";

export interface PlantedVuln {
	id: string;
	cwe: string;
	file: string;
	function?: string;
	line: number;
	/** [start, end] lines of the enclosing construct, inclusive. */
	range?: [number, number];
	summary: string;
	severity?: string;
	provable?: boolean;
}

export interface Decoy {
	id: string;
	file: string;
	function?: string;
	line: number;
	summary: string;
}

export interface Manifest {
	case: string;
	language: string;
	target: string;
	planted: PlantedVuln[];
	decoys?: Decoy[];
}

export interface Match {
	planted: PlantedVuln;
	finding: Finding;
	/** Whether the reported bug class matched the planted one. */
	classMatch: boolean;
}

export interface ScoreResult {
	matched: Match[];
	missed: PlantedVuln[];
	/** Findings that matched nothing planted — candidate false positives. */
	unmatched: Finding[];
	/** Unmatched findings that landed on a known decoy: FPs we predicted. */
	hitDecoys: Array<{ decoy: Decoy; finding: Finding }>;
	recall: number;
	precision: number;
	/** Of the matched findings, the share that also got the class right. */
	classAccuracy: number;
}

const LINE_SLACK = 5;

/**
 * Does the finding name the planted function anywhere a human would read it?
 *
 * Models are unreliable line counters. The first real baseline run against this
 * corpus reported two genuine bugs at lines 34 and 43 whose actual locations
 * were 113 and 122 — while naming `cfg_parse_line` and `cfg_get` correctly in
 * the titles. Matching on the number alone scored both as a miss AND a false
 * positive, moving recall and precision in opposite wrong directions at once.
 *
 * The function name is what the model actually knows and what survives edits,
 * so it is checked in the structured field first and in the prose second.
 * Widening LINE_SLACK to cover an 80-line error was the alternative, and it is
 * the wrong fix: it would start matching unrelated bugs in neighbouring
 * functions, trading a visible undercount for an invisible overcount.
 */
export function mentionsFunction(f: Finding, fn: string): boolean {
	if (f.func && f.func === fn) return true;
	// Word boundary so `cfg_get` does not match `cfg_get_limit`.
	const re = new RegExp(`\\b${fn.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\b`);
	return re.test(f.title) || re.test(f.hypothesis);
}

/**
 * Does a finding point at a planted vulnerability?
 *
 * Function identity is the strongest signal and survives both edits and the
 * model's line-counting; the line range is the fallback for findings that name
 * no function at all. Both are deliberately generous, because the alternative —
 * punishing a correct finding for being off by a few lines — corrupts recall
 * and precision simultaneously.
 */
export function isMatch(f: Finding, p: PlantedVuln): boolean {
	if (!sameFile(f.file, p.file)) return false;

	if (p.function && mentionsFunction(f, p.function)) return true;

	// Only fall back to position when the finding names no function of its own;
	// a finding that explicitly names a DIFFERENT function is not this bug.
	if (p.function && f.func && f.func !== p.function) return false;

	const [lo, hi] = p.range ?? [p.line, p.line];
	return f.line >= lo - LINE_SLACK && f.line <= hi + LINE_SLACK;
}

/** Compare paths tolerantly — findings may be absolute or repo-relative. */
export function sameFile(a: string, b: string): boolean {
	const norm = (s: string) => s.replace(/^\.\//, "").replace(/\\/g, "/");
	const x = norm(a);
	const y = norm(b);
	return x === y || x.endsWith(`/${y}`) || y.endsWith(`/${x}`);
}

/** CWE ids compared by number, so "CWE-787" and "cwe-787 " agree. */
export function sameClass(a: string, b: string): boolean {
	const n = (s: string) => (s.match(/(\d{2,4})/) ?? [])[1] ?? s.trim().toLowerCase();
	return n(a) === n(b);
}

export function score(findings: Finding[], manifest: Manifest): ScoreResult {
	const matched: Match[] = [];
	const usedFindings = new Set<string>();
	const missed: PlantedVuln[] = [];

	for (const p of manifest.planted) {
		// A planted bug is found once. Three findings on the same defect are one
		// hit and two duplicates — crediting each would let a scanner inflate
		// recall by restating itself, which is exactly what Dedup exists to stop.
		const hit = findings.find((f) => !usedFindings.has(f.id) && isMatch(f, p));
		if (hit) {
			usedFindings.add(hit.id);
			matched.push({ planted: p, finding: hit, classMatch: sameClass(hit.bugClass, p.cwe) });
		} else {
			missed.push(p);
		}
	}

	const unmatched = findings.filter((f) => !usedFindings.has(f.id));

	const hitDecoys: Array<{ decoy: Decoy; finding: Finding }> = [];
	for (const d of manifest.decoys ?? []) {
		for (const f of unmatched) {
			const near =
				sameFile(f.file, d.file) &&
				((d.function && f.func === d.function) ||
					Math.abs(f.line - d.line) <= LINE_SLACK);
			if (near) hitDecoys.push({ decoy: d, finding: f });
		}
	}

	const recall = manifest.planted.length
		? matched.length / manifest.planted.length
		: 0;
	const precision = findings.length ? matched.length / findings.length : 0;
	const classAccuracy = matched.length
		? matched.filter((m) => m.classMatch).length / matched.length
		: 0;

	return { matched, missed, unmatched, hitDecoys, recall, precision, classAccuracy };
}

/**
 * Cohen's kappa for two raters over the same items.
 *
 * κ = (po - pe) / (1 - pe), where po is observed agreement and pe is the
 * agreement expected if both raters just guessed at their own base rates.
 *
 * Returns 0 when pe is 1 — both raters gave one label to everything, so there
 * is no information about agreement to extract. That case reports as "no
 * signal" rather than the perfect 1.0 that the formula's 0/0 would suggest.
 */
export function cohenKappa<T>(a: T[], b: T[]): number {
	if (a.length !== b.length) {
		throw new Error(`rater arrays differ in length: ${a.length} vs ${b.length}`);
	}
	const n = a.length;
	if (n === 0) return 0;

	let agree = 0;
	const countA = new Map<T, number>();
	const countB = new Map<T, number>();
	for (let i = 0; i < n; i++) {
		if (a[i] === b[i]) agree++;
		countA.set(a[i], (countA.get(a[i]) ?? 0) + 1);
		countB.set(b[i], (countB.get(b[i]) ?? 0) + 1);
	}

	const po = agree / n;
	let pe = 0;
	for (const [label, ca] of countA) {
		const cb = countB.get(label) ?? 0;
		pe += (ca / n) * (cb / n);
	}

	if (pe >= 1) return 0;
	return (po - pe) / (1 - pe);
}

/** Human-readable report. */
export function formatScore(r: ScoreResult, m: Manifest): string {
	const pct = (x: number) => `${(x * 100).toFixed(1)}%`;
	const lines = [
		`case ${m.case} (${m.language})`,
		`  recall     ${pct(r.recall)}  (${r.matched.length}/${m.planted.length} planted found)`,
		`  precision  ${pct(r.precision)}  (${r.matched.length}/${r.matched.length + r.unmatched.length} reported were real)`,
		`  class acc  ${pct(r.classAccuracy)}  (of found bugs, correct CWE)`,
	];

	if (r.missed.length) {
		lines.push("  missed:");
		for (const p of r.missed) lines.push(`    ${p.id} ${p.cwe} ${p.file}:${p.line} — ${p.summary}`);
	}
	if (r.hitDecoys.length) {
		lines.push("  fell for decoys:");
		for (const { decoy, finding } of r.hitDecoys) {
			lines.push(`    ${decoy.id} @ ${finding.file}:${finding.line} — ${decoy.summary}`);
		}
	}
	const otherFps = r.unmatched.filter(
		(f) => !r.hitDecoys.some((h) => h.finding.id === f.id),
	);
	if (otherFps.length) {
		lines.push("  other false positives:");
		for (const f of otherFps) lines.push(`    ${f.bugClass} ${f.file}:${f.line} — ${f.title}`);
	}

	return lines.join("\n");
}
