/**
 * Tests for the pinned board.
 *
 * Run with: /home/inniang/.bun/bin/bun test
 *
 * The layout is pure, so none of this needs a terminal, a model or a store.
 * The assertion carrying most of the weight is the boring one: no rendered line
 * may exceed the width it was given. The board is a widget above the editor, so
 * a single overlong line wraps and forces pi to redraw the whole transcript on
 * every pipeline event.
 */

import { describe, expect, test } from "bun:test";

import {
	buildBoard,
	displayWidth,
	emptyStages,
	findingRow,
	headerLine,
	pad,
	rankFindings,
	stageLine,
	truncate,
	type BoardModel,
} from "../extensions/strike/board.ts";
import type { Finding, FindingState } from "../extensions/strike/findings.ts";

function finding(over: Partial<Finding> = {}): Finding {
	return {
		id: "abc123",
		state: "hypothesized",
		title: "heap overflow in parse_hdr",
		bugClass: "CWE-787",
		file: "src/parse.c",
		line: 214,
		func: "parse_hdr",
		hypothesis: "len unbounded",
		evidence: [],
		auditor: "memory-safety",
		auditorModel: "glm-5.2",
		votes: [],
		notes: [],
		createdAt: "2026-08-10T00:00:00Z",
		updatedAt: "2026-08-10T00:00:00Z",
		...over,
	};
}

function votedFinding(score = "2/3"): Finding {
	// votes sized so tally renders `score` exactly — "2/3" fills the minimum
	// score column with no trailing padding, which is the case that overflows.
	const n = Number(score.split("/")[1]);
	const affirm = Number(score.split("/")[0]);
	const votes = Array.from({ length: n }, (_, i) => ({
		voter: `voter-${i}`,
		model: `model-${i}`,
		verdict: (i < affirm ? "affirm" : "refute") as const,
		rationale: "r",
	}));
	return finding({
		id: "d",
		state: "contested",
		title: "format string in log_event",
		file: "src/log.c",
		line: 44,
		votes,
	});
}

function model(over: Partial<BoardModel> = {}): BoardModel {
	return {
		target: "myrepo",
		commit: "a1b2c3d4e5f6",
		panel: { auditor: "glm-5.2", counterpoint: "deepseek-v4-flash" },
		stages: emptyStages(),
		findings: [finding()],
		eventCount: 3,
		...over,
	};
}

describe("displayWidth", () => {
	test("counts CJK as two columns", () => {
		expect(displayWidth("日本語")).toBe(6);
	});

	test("counts emoji as two columns", () => {
		expect(displayWidth("🔥")).toBe(2);
	});

	test("ignores combining marks", () => {
		expect(displayWidth("é")).toBe(1);
	});

	test("plain ascii is its length", () => {
		expect(displayWidth("parse_hdr")).toBe(9);
	});
});

describe("truncate and pad", () => {
	test("truncate never exceeds the width", () => {
		for (const w of [1, 2, 3, 8, 20]) {
			expect(displayWidth(truncate("a very long finding title here", w))).toBeLessThanOrEqual(w);
		}
	});

	test("truncate leaves short strings alone", () => {
		expect(truncate("short", 20)).toBe("short");
	});

	test("truncate does not split a wide char across the boundary", () => {
		// Cutting mid-glyph is how a board that passes its width test still wraps.
		for (const w of [3, 4, 5, 6, 7]) {
			expect(displayWidth(truncate("日本語テスト", w))).toBeLessThanOrEqual(w);
		}
	});

	test("pad hits the width exactly, both directions", () => {
		expect(displayWidth(pad("ab", 6))).toBe(6);
		expect(displayWidth(pad("abcdefghij", 6))).toBe(6);
		expect(displayWidth(pad("日本語テスト", 5))).toBeLessThanOrEqual(5);
	});
});

describe("width invariant", () => {
	const widths = [12, 20, 40, 60, 80, 100, 120, 200];

	test("every board line fits, at every width", () => {
		const m = model({
			findings: [
				finding(),
				finding({ id: "b", state: "proven", title: "use-after-free in free_ctx", file: "src/ctx.c", line: 88 }),
				finding({ id: "c", state: "refuted", title: "oob read in copy", file: "src/copy.c", line: 12 }),
				votedFinding(),
			],
			stages: { ...emptyStages(), scan: { kind: "running", done: 42, total: 318 } },
		});

		for (const w of widths) {
			for (const line of buildBoard(m, w)) {
				expect(displayWidth(line)).toBeLessThanOrEqual(w);
			}
		}
	});

	test("holds for pathological content", () => {
		const m = model({
			target: "a".repeat(200),
			findings: [
				finding({ title: "日本語".repeat(40), file: "src/" + "x".repeat(120) + ".c" }),
				finding({ id: "e", title: "🔥".repeat(50), bugClass: "CWE-" + "9".repeat(30) }),
			],
		});
		for (const w of widths) {
			for (const line of buildBoard(m, w)) {
				expect(displayWidth(line)).toBeLessThanOrEqual(w);
			}
		}
	});

	test("individual components respect their width", () => {
		for (const w of widths) {
			expect(displayWidth(headerLine(model(), w))).toBeLessThanOrEqual(w);
			expect(displayWidth(stageLine(emptyStages(), w))).toBeLessThanOrEqual(w);
			expect(displayWidth(findingRow(finding(), w))).toBeLessThanOrEqual(w);
			expect(displayWidth(findingRow(votedFinding(), w))).toBeLessThanOrEqual(w);
		}
	});

	test("a voted finding fits: the score column is what hides the overflow", () => {
		// The regression this pins: with votes on file the score column fills
		// its width exactly (no trailing padding to trim), and a row that
		// miscounts one separator space comes out one column too wide.
		for (const w of widths) {
			expect(displayWidth(findingRow(votedFinding(), w))).toBeLessThanOrEqual(w);
			expect(displayWidth(findingRow(votedFinding("123/456"), w))).toBeLessThanOrEqual(w);
		}
	});

	test("a terminal too narrow to be useful renders nothing", () => {
		expect(buildBoard(model(), 8)).toEqual([]);
	});
});

describe("ranking", () => {
	test("proven outranks contested outranks refuted", () => {
		const order = rankFindings([
			finding({ id: "r", state: "refuted" }),
			finding({ id: "c", state: "contested" }),
			finding({ id: "p", state: "proven" }),
		]).map((f) => f.id);
		expect(order).toEqual(["p", "c", "r"]);
	});

	test("refuted findings are ranked down but never dropped", () => {
		// A hidden refutation is an invisible wrong decision.
		const m = model({
			findings: [finding({ state: "refuted", title: "oob read in copy" })],
		});
		const rendered = buildBoard(m, 80).join("\n");
		expect(rendered).toContain("oob read in copy");
	});
});

describe("board content", () => {
	test("names the panel, because it is what makes the run trustworthy", () => {
		expect(headerLine(model(), 120)).toContain("deepseek-v4-flash");
	});

	test("shows scan progress", () => {
		const s = { ...emptyStages(), scan: { kind: "running" as const, done: 42, total: 318 } };
		expect(stageLine(s, 120)).toContain("42/318");
	});

	test("states how many findings are hidden rather than cutting silently", () => {
		const many = Array.from({ length: 20 }, (_, i) =>
			finding({ id: `f${i}`, line: i }),
		);
		const rendered = buildBoard(model({ findings: many }), 80, 5).join("\n");
		expect(rendered).toContain("15 more");
	});

	test("an empty run says so", () => {
		expect(buildBoard(model({ findings: [] }), 80).join("\n")).toContain(
			"no findings yet",
		);
	});
});
