/**
 * Tests for the function index.
 *
 * Run with: /home/inniang/.bun/bin/bun test
 *
 * Scan fans out per function, so a function missing from this index is a region
 * nobody audits. That failure is invisible at the point it happens and shows up
 * much later as unexplained zero recall, which is why the awkward cases here
 * (a brace inside a string, a brace inside a comment, a prototype that looks
 * like a definition) get their own tests rather than being trusted.
 */

import { describe, expect, test } from "bun:test";
import { join } from "node:path";

import {
	indexC,
	indexFiles,
	indexPython,
	languageOf,
	scrub,
} from "../extensions/strike/prepare/symbols.ts";

const CORPUS = join(import.meta.dir, "..", "eval", "corpus", "libcfg", "repo");

describe("scrub", () => {
	test("preserves length, so line numbers stay exact", () => {
		const src = 'int x; /* comment */ char *s = "hello";\nint y;\n';
		expect(scrub(src)).toHaveLength(src.length);
	});

	test("preserves newlines", () => {
		const src = "/* multi\nline\ncomment */\nint x;\n";
		expect(scrub(src).split("\n")).toHaveLength(src.split("\n").length);
	});

	test("blanks line comments", () => {
		expect(scrub("int x; // }\n").includes("}")).toBe(false);
	});

	test("blanks block comments", () => {
		expect(scrub("/* { } */ int x;").includes("{")).toBe(false);
	});

	test("blanks string literals", () => {
		expect(scrub('char *s = "{ not a brace }";').includes("{")).toBe(false);
	});

	test("handles escaped quotes inside strings", () => {
		const src = 'char *s = "a \\" { b"; int y;';
		expect(scrub(src).includes("{")).toBe(false);
	});

	test("an unterminated string does not eat the rest of the file", () => {
		// Otherwise one typo silently removes every later function from the index.
		const src = 'char *s = "oops\nint later(void) { return 1; }\n';
		expect(scrub(src)).toContain("later");
	});
});

describe("indexC", () => {
	test("finds a simple definition with its range", () => {
		const src = ["int add(int a, int b)", "{", "    return a + b;", "}", ""].join("\n");
		const [f] = indexC("x.c", src);
		expect(f.name).toBe("add");
		expect(f.startLine).toBe(1);
		expect(f.endLine).toBe(4);
	});

	test("ignores prototypes", () => {
		expect(indexC("x.h", "int add(int a, int b);\n")).toEqual([]);
	});

	test("does not index control keywords as functions", () => {
		const src = [
			"void f(void)",
			"{",
			"    if (x) { y(); }",
			"    while (z) { w(); }",
			"    switch (q) { default: break; }",
			"}",
		].join("\n");
		expect(indexC("x.c", src).map((s) => s.name)).toEqual(["f"]);
	});

	test("a brace inside a string does not truncate the index", () => {
		const src = [
			'void a(void) { const char *s = "}"; }',
			"void b(void) { return; }",
		].join("\n");
		expect(indexC("x.c", src).map((s) => s.name)).toEqual(["a", "b"]);
	});

	test("a brace inside a comment does not truncate the index", () => {
		const src = ["void a(void) { /* } */ }", "void b(void) { return; }"].join("\n");
		expect(indexC("x.c", src).map((s) => s.name)).toEqual(["a", "b"]);
	});

	test("does not index call sites inside a body", () => {
		const src = "void outer(void)\n{\n    inner(1);\n    other(2);\n}\n";
		expect(indexC("x.c", src).map((s) => s.name)).toEqual(["outer"]);
	});

	test("captures the signature line", () => {
		const src = "static int helper(const char *p)\n{\n    return 0;\n}\n";
		expect(indexC("x.c", src)[0].signature).toBe("static int helper(const char *p)");
	});
});

describe("indexPython", () => {
	test("finds defs and their extent", () => {
		const src = ["def a():", "    return 1", "", "def b():", "    return 2", ""].join("\n");
		const got = indexPython("x.py", src);
		expect(got.map((s) => s.name)).toEqual(["a", "b"]);
		expect(got[0].startLine).toBe(1);
		expect(got[0].endLine).toBe(2);
	});

	test("finds async defs", () => {
		expect(indexPython("x.py", "async def go():\n    pass\n")[0].name).toBe("go");
	});
});

describe("languageOf", () => {
	test("maps known extensions", () => {
		expect(languageOf("a/b.c")).toBe("c");
		expect(languageOf("a/b.h")).toBe("c");
		expect(languageOf("a/b.py")).toBe("python");
	});

	test("unknown extensions are unknown, not guessed", () => {
		expect(languageOf("README.md")).toBe("unknown");
		expect(languageOf("Makefile")).toBe("unknown");
	});
});

describe("indexing the real corpus", () => {
	const files = ["src/cfg.c", "src/util.c", "src/hooks.c", "src/cfg.h"];
	const result = indexFiles(CORPUS, files);
	const byName = new Map(result.symbols.map((s) => [s.name, s]));

	test("finds every function that holds a planted bug", () => {
		for (const fn of [
			"cfg_parse_line",
			"cfg_get",
			"cfg_grow",
			"cfg_alloc_array",
			"cfg_log",
			"cfg_run_hook",
		]) {
			expect(byName.has(fn)).toBe(true);
		}
	});

	test("every planted line falls inside its function's range", () => {
		// This is the property that lets Scan hand a worker an exact range
		// instead of making it count lines, which is where the first baseline
		// run lost two findings.
		const planted: Array<[string, number]> = [
			["cfg_parse_line", 113],
			["cfg_get", 122],
			["cfg_grow", 78],
			["cfg_alloc_array", 13],
			["cfg_log", 26],
			["cfg_run_hook", 25],
		];
		for (const [fn, line] of planted) {
			const s = byName.get(fn)!;
			expect(line).toBeGreaterThanOrEqual(s.startLine);
			expect(line).toBeLessThanOrEqual(s.endLine);
		}
	});

	test("ranges do not overlap", () => {
		const inCfg = result.symbols
			.filter((s) => s.file === "src/cfg.c")
			.sort((a, b) => a.startLine - b.startLine);
		for (let i = 1; i < inCfg.length; i++) {
			expect(inCfg[i].startLine).toBeGreaterThan(inCfg[i - 1].endLine);
		}
	});

	test("a header with only declarations is reported, not silently dropped", () => {
		expect(result.skipped.some((s) => s.file === "src/cfg.h")).toBe(true);
	});

	test("an unsupported file type is reported", () => {
		const r = indexFiles(CORPUS, ["src/cfg.c", "Makefile"]);
		expect(r.skipped.some((s) => s.file === "Makefile")).toBe(true);
	});
});
