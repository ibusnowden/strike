/**
 * Regression tests for finding→planted matching.
 *
 * Run with: /home/inniang/.bun/bin/bun test
 *
 * These exist because of a real miscount. The first baseline run of the libcfg
 * corpus produced three correct findings; the harness scored one. The model had
 * named `cfg_parse_line` and `cfg_get` correctly in its titles but reported
 * their lines as 34 and 43 when the truth was 113 and 122, and left the `func`
 * field empty. Position-only matching turned two genuine hits into two misses
 * AND two false positives, reporting 16.7% recall / 33.3% precision for a run
 * that actually achieved 50% / 100%.
 *
 * The fixtures below are that run, verbatim.
 */

import { describe, expect, test } from "bun:test";

import { isMatch, mentionsFunction, score, type Manifest } from "../eval/harness/score.ts";
import type { Finding } from "../extensions/strike/findings.ts";

function finding(over: Partial<Finding> = {}): Finding {
	return {
		id: Math.random().toString(36).slice(2),
		state: "hypothesized",
		title: "t",
		bugClass: "CWE-787",
		file: "src/cfg.c",
		line: 1,
		hypothesis: "h",
		evidence: [],
		auditor: "a",
		auditorModel: "deepseek-v4-flash",
		votes: [],
		notes: [],
		createdAt: "",
		updatedAt: "",
		...over,
	};
}

/** The three findings the real baseline run actually produced. */
const BASELINE: Finding[] = [
	finding({
		id: "1",
		bugClass: "CWE-787",
		file: "src/cfg.c",
		line: 34,
		func: undefined,
		title: "heap buffer overflow in cfg_parse_line on unbounded value length",
	}),
	finding({
		id: "2",
		bugClass: "CWE-134",
		file: "src/util.c",
		line: 26,
		func: undefined,
		title: "format string vulnerability in cfg_log via cfg_dump",
	}),
	finding({
		id: "3",
		bugClass: "CWE-125",
		file: "src/cfg.c",
		line: 43,
		func: undefined,
		title: "heap out-of-bounds read in cfg_get off-by-one loop",
	}),
];

const MANIFEST: Manifest = {
	case: "libcfg",
	language: "c",
	target: "repo",
	planted: [
		{ id: "value-overflow", cwe: "CWE-787", file: "src/cfg.c", function: "cfg_parse_line", line: 113, range: [100, 118], summary: "" },
		{ id: "get-off-by-one", cwe: "CWE-125", file: "src/cfg.c", function: "cfg_get", line: 122, range: [120, 128], summary: "" },
		{ id: "grow-double-free", cwe: "CWE-415", file: "src/cfg.c", function: "cfg_grow", line: 78, range: [72, 84], summary: "" },
		{ id: "alloc-int-overflow", cwe: "CWE-190", file: "src/util.c", function: "cfg_alloc_array", line: 13, range: [10, 18], summary: "" },
		{ id: "log-format-string", cwe: "CWE-134", file: "src/util.c", function: "cfg_log", line: 26, range: [22, 30], summary: "" },
		{ id: "hook-command-injection", cwe: "CWE-78", file: "src/hooks.c", function: "cfg_run_hook", line: 25, range: [14, 26], summary: "" },
	],
	decoys: [
		{ id: "copy-token-bounded", file: "src/util.c", function: "cfg_copy_token", line: 43, summary: "guarded" },
	],
};

describe("the regression itself", () => {
	test("the real baseline scores 3/6 recall at 100% precision", () => {
		const r = score(BASELINE, MANIFEST);
		expect(r.matched).toHaveLength(3);
		expect(r.recall).toBeCloseTo(0.5);
		expect(r.precision).toBe(1);
		expect(r.unmatched).toEqual([]);
	});

	test("a correct finding 80 lines off is still a hit when it names the function", () => {
		expect(isMatch(BASELINE[0], MANIFEST.planted[0])).toBe(true);
		expect(isMatch(BASELINE[2], MANIFEST.planted[1])).toBe(true);
	});

	test("it does not fall for the decoy just because the line matches", () => {
		// BASELINE[2] is at src/cfg.c:43; the decoy is src/util.c:43. Different
		// file, so position alone must not create a match.
		const r = score(BASELINE, MANIFEST);
		expect(r.hitDecoys).toEqual([]);
	});
});

describe("mentionsFunction", () => {
	test("finds the name in the structured field", () => {
		expect(mentionsFunction(finding({ func: "cfg_get" }), "cfg_get")).toBe(true);
	});

	test("finds the name in the title", () => {
		expect(mentionsFunction(finding({ title: "oob read in cfg_get loop" }), "cfg_get")).toBe(true);
	});

	test("finds the name in the hypothesis", () => {
		expect(mentionsFunction(finding({ hypothesis: "cfg_get reads past the end" }), "cfg_get")).toBe(true);
	});

	test("respects word boundaries", () => {
		// cfg_get must not match cfg_get_limit, or two distinct findings collapse.
		expect(mentionsFunction(finding({ title: "issue in cfg_get_limit" }), "cfg_get")).toBe(false);
	});

	test("absent name is not a match", () => {
		expect(mentionsFunction(finding({ title: "something else" }), "cfg_get")).toBe(false);
	});
});

describe("guarding against over-matching", () => {
	test("a finding naming a DIFFERENT function does not match on position", () => {
		// Otherwise widening tolerance quietly credits the wrong bug.
		const f = finding({ func: "cfg_close", line: 113, file: "src/cfg.c" });
		expect(isMatch(f, MANIFEST.planted[0])).toBe(false);
	});

	test("a finding with no function still matches by position", () => {
		const f = finding({ func: undefined, line: 110, file: "src/cfg.c", title: "x", hypothesis: "y" });
		expect(isMatch(f, MANIFEST.planted[0])).toBe(true);
	});

	test("a wrong-file finding never matches", () => {
		const f = finding({ file: "src/other.c", title: "bug in cfg_parse_line" });
		expect(isMatch(f, MANIFEST.planted[0])).toBe(false);
	});
});
