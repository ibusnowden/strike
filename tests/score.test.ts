/**
 * Tests for scoring.
 *
 * Run with: /home/inniang/.bun/bin/bun test
 *
 * Two failure modes are worth more than the rest, and both would make Strike
 * look better than it is:
 *   - strict line matching, which turns one slightly-off correct finding into
 *     a miss AND a false positive at the same time;
 *   - raw agreement standing in for kappa on a lopsided corpus, which reports
 *     a strong number for raters carrying no information.
 */

import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";

import {
	cohenKappa,
	formatScore,
	isMatch,
	sameClass,
	sameFile,
	score,
	type Manifest,
	type PlantedVuln,
} from "../eval/harness/score.ts";
import type { Finding } from "../extensions/strike/findings.ts";

const MANIFEST: Manifest = JSON.parse(
	readFileSync(
		join(import.meta.dir, "..", "eval", "corpus", "libcfg", "manifest.json"),
		"utf8",
	),
);

function finding(over: Partial<Finding> = {}): Finding {
	return {
		id: Math.random().toString(36).slice(2),
		state: "hypothesized",
		title: "t",
		bugClass: "CWE-787",
		file: "src/cfg.c",
		line: 113,
		func: "cfg_parse_line",
		hypothesis: "h",
		evidence: [],
		auditor: "a",
		auditorModel: "m",
		votes: [],
		notes: [],
		createdAt: "",
		updatedAt: "",
		...over,
	};
}

const planted: PlantedVuln = {
	id: "value-overflow",
	cwe: "CWE-787",
	file: "src/cfg.c",
	function: "cfg_parse_line",
	line: 113,
	range: [100, 118],
	summary: "s",
};

describe("the shipped manifest is well formed", () => {
	test("every planted vuln has a location and a class", () => {
		expect(MANIFEST.planted.length).toBeGreaterThan(0);
		for (const p of MANIFEST.planted) {
			expect(p.file).toBeTruthy();
			expect(p.cwe).toMatch(/^CWE-\d+$/);
			expect(p.line).toBeGreaterThan(0);
		}
	});

	test("it ships decoys, so precision has a way to be wrong", () => {
		expect((MANIFEST.decoys ?? []).length).toBeGreaterThan(0);
	});

	test("planted ids are unique", () => {
		const ids = MANIFEST.planted.map((p) => p.id);
		expect(new Set(ids).size).toBe(ids.length);
	});
});

describe("matching is tolerant of drift", () => {
	test("an exact hit matches", () => {
		expect(isMatch(finding(), planted)).toBe(true);
	});

	test("a few lines off still matches", () => {
		expect(isMatch(finding({ line: 116, func: undefined }), planted)).toBe(true);
	});

	test("the enclosing function matches even when the line is far off", () => {
		expect(isMatch(finding({ line: 101 }), planted)).toBe(true);
	});

	test("a different file never matches", () => {
		expect(isMatch(finding({ file: "src/util.c" }), planted)).toBe(false);
	});

	test("a distant line in the same file does not match", () => {
		expect(isMatch(finding({ line: 400, func: undefined }), planted)).toBe(false);
	});

	test("the wrong class still counts as found, but is flagged", () => {
		// "found the bug, mislabelled it" and "missed the bug" are different
		// outcomes and must not be collapsed.
		const r = score([finding({ bugClass: "CWE-120" })], {
			...MANIFEST,
			planted: [planted],
			decoys: [],
		});
		expect(r.matched).toHaveLength(1);
		expect(r.matched[0].classMatch).toBe(false);
		expect(r.recall).toBe(1);
		expect(r.classAccuracy).toBe(0);
	});
});

describe("path and class comparison", () => {
	test("absolute and relative paths agree", () => {
		expect(sameFile("/tmp/x/repo/src/cfg.c", "src/cfg.c")).toBe(true);
	});

	test("different files disagree", () => {
		expect(sameFile("src/cfg.c", "src/util.c")).toBe(false);
	});

	test("CWE ids compare by number", () => {
		expect(sameClass("CWE-787", "cwe-787 ")).toBe(true);
		expect(sameClass("CWE-787", "CWE-125")).toBe(false);
	});
});

describe("score arithmetic", () => {
	const mini: Manifest = {
		case: "mini",
		language: "c",
		target: "repo",
		planted: [
			planted,
			{ id: "b", cwe: "CWE-125", file: "src/cfg.c", function: "cfg_get", line: 122, summary: "s" },
		],
		decoys: [
			{ id: "d", file: "src/util.c", function: "cfg_copy_token", line: 43, summary: "guarded" },
		],
	};

	test("perfect run", () => {
		const r = score(
			[finding(), finding({ func: "cfg_get", line: 122, bugClass: "CWE-125" })],
			mini,
		);
		expect(r.recall).toBe(1);
		expect(r.precision).toBe(1);
		expect(r.missed).toEqual([]);
	});

	test("a miss lowers recall but not precision", () => {
		const r = score([finding()], mini);
		expect(r.recall).toBe(0.5);
		expect(r.precision).toBe(1);
		expect(r.missed.map((p) => p.id)).toEqual(["b"]);
	});

	test("a false positive lowers precision but not recall", () => {
		const r = score(
			[
				finding(),
				finding({ func: "cfg_get", line: 122, bugClass: "CWE-125" }),
				finding({ file: "src/hooks.c", line: 34, func: "cfg_get_limit" }),
			],
			mini,
		);
		expect(r.recall).toBe(1);
		expect(r.precision).toBeCloseTo(2 / 3);
		expect(r.unmatched).toHaveLength(1);
	});

	test("two findings on one planted bug count as one hit, not two", () => {
		// Otherwise a scanner inflates recall by restating itself.
		const r = score([finding(), finding({ line: 114 })], mini);
		expect(r.matched).toHaveLength(1);
		expect(r.recall).toBe(1 / mini.planted.length);
	});

	test("the restatement is a duplicate, not a false positive", () => {
		// Scan runs several auditors over one function on purpose, so duplicates
		// are the normal output, not an error. Calling a CORRECT finding a false
		// positive reports a precision collapse caused by the system working —
		// and would argue for reverting the fan-out that produced the recall.
		const r = score([finding(), finding({ line: 114 })], mini);
		expect(r.duplicates).toHaveLength(1);
		expect(r.unmatched).toEqual([]);
		expect(r.precision).toBe(1);
	});

	test("when two findings hit one bug, the right class gets the credit", () => {
		// Measured: the corpus format string is found by `memory` as CWE-787 and by
		// `injection` as CWE-134. Crediting whichever was written first made class
		// accuracy a coin flip over auditor ordering rather than a fact about the
		// system's output.
		// Both point at `value-overflow` (CWE-787); only one names the class.
		const wrong = finding({ bugClass: "CWE-134" });
		const right = finding({ bugClass: "CWE-787", line: 114 });
		for (const order of [
			[wrong, right],
			[right, wrong],
		]) {
			const r = score(order, mini);
			expect(r.matched).toHaveLength(1);
			expect(r.matched[0].classMatch).toBe(true);
		}
		// And a bug found only under the wrong class still scores as wrong.
		expect(score([wrong], mini).matched[0].classMatch).toBe(false);
	});

	test("a duplicate is still counted and shown, not hidden", () => {
		const text = formatScore(score([finding(), finding({ line: 114 })], mini), mini);
		expect(text).toContain("duplicates 1");
		expect(text).toContain("Dedup's job");
	});

	test("falling for a decoy is reported as such", () => {
		const r = score(
			[finding({ file: "src/util.c", line: 43, func: "cfg_copy_token" })],
			mini,
		);
		expect(r.hitDecoys).toHaveLength(1);
		expect(r.hitDecoys[0].decoy.id).toBe("d");
	});

	test("reporting nothing scores zero recall, not a division by zero", () => {
		const r = score([], mini);
		expect(r.recall).toBe(0);
		expect(r.precision).toBe(0);
		expect(Number.isNaN(r.precision)).toBe(false);
	});
});

describe("cohenKappa", () => {
	test("perfect agreement on a balanced set is 1", () => {
		expect(cohenKappa(["a", "b", "a", "b"], ["a", "b", "a", "b"])).toBeCloseTo(1);
	});

	test("chance-level agreement is about 0", () => {
		const a = ["a", "a", "b", "b"];
		const b = ["a", "b", "a", "b"];
		expect(Math.abs(cohenKappa(a, b))).toBeLessThan(0.01);
	});

	test("90% raw agreement from two constant raters scores 0", () => {
		// THE test. On a corpus that is 90% false positives, two raters that
		// always say "false positive" agree 90% of the time while carrying no
		// information whatsoever. Raw agreement calls that excellent; kappa
		// correctly calls it nothing.
		const items = Array.from({ length: 100 }, (_, i) => (i < 90 ? "fp" : "real"));
		const alwaysFp = items.map(() => "fp");
		const raw =
			alwaysFp.filter((v, i) => v === items[i]).length / items.length;
		expect(raw).toBeCloseTo(0.9);
		expect(cohenKappa(alwaysFp, alwaysFp.slice())).toBe(0);
	});

	test("disagreement worse than chance is negative", () => {
		expect(cohenKappa(["a", "a", "b", "b"], ["b", "b", "a", "a"])).toBeLessThan(0);
	});

	test("mismatched lengths are an error, not a silent truncation", () => {
		expect(() => cohenKappa(["a"], ["a", "b"])).toThrow();
	});

	test("an empty comparison is 0", () => {
		expect(cohenKappa([], [])).toBe(0);
	});
});
